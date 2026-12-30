use super::{
  BlockBatch, DEFAULT_SLOT, ExecOp, ExecProgram, ExprInstr, FastPropArg, GuardedTarget, InlineSummary, MAX_EXPR_ARITY, MAX_EXPR_INSTRS, MAX_EXPR_NODES, MAX_EXPR_STACK, OpRange, SimpleRef, StrSpan,
  check_max, depth_err,
};
use crate::error::TemplateError;
use cordis_ssr::{CleanHtmlScanState, CleanHtmlValidator, TemplateChunkFlags, TemplateValue, scan_clean_html_chunk};
use std::collections::HashSet;

impl ExecProgram {
  fn check_str_span(&self, (off, len): StrSpan) -> Result<(), TemplateError> {
    let start = off as usize;
    let end = start.checked_add(len as usize).ok_or_else(|| TemplateError::Codec("string pool span overflow".into()))?;
    check_max(end <= self.pool.len() && self.pool.is_char_boundary(start) && self.pool.is_char_boundary(end), || format!("string pool span ({off}, {len}) out of bounds (len {})", self.pool.len()))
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
    check_max((pid as usize) < self.prop_names.len(), || format!("prop index {pid} out of bounds (len {})", self.prop_names.len()))
  }
  fn check_expr(&self, idx: u32) -> Result<(), TemplateError> {
    check_max((idx as usize) < self.expr_progs.len(), || format!("expr_prog index {idx} out of bounds (len {})", self.expr_progs.len()))
  }
  fn check_expr_budget(&self, idx: u32, max_fuel: u32, max_depth: u16) -> Result<(), TemplateError> {
    self.check_expr(idx)?;
    let (_, static_fuel, prog_depth, _) = self.expr_progs[idx as usize];
    check_max(static_fuel <= max_fuel && prog_depth <= max_depth, || format!("expr_prog {idx} budget ({static_fuel}, {prog_depth}) exceeds precharge ({max_fuel}, {max_depth})"))
  }
  fn check_sref(&self, r: SimpleRef) -> Result<(), TemplateError> {
    match r {
      SimpleRef::Local(slot) => check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots)),
      SimpleRef::LocalField(slot, f) => {
        check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?;
        self.check_str_span(f)
      }
      SimpleRef::PropField(pid, _) => self.check_prop(pid),
    }
  }
  pub(super) fn validate_decoded(&self, fm_slots: u32, max_depth: Option<usize>) -> Result<(InlineSummary, usize, TemplateChunkFlags), TemplateError> {
    let depth_limit = max_depth.unwrap_or(usize::MAX);
    check_max(self.expr_instrs.len() <= MAX_EXPR_INSTRS, || format!("compiled expression bytecode length {} exceeds maximum of {MAX_EXPR_INSTRS}", self.expr_instrs.len()))?;
    check_max(self.expr_progs.len() <= MAX_EXPR_NODES, || format!("expression program count {} exceeds maximum of {MAX_EXPR_NODES}", self.expr_progs.len()))?;
    check_max(fm_slots as usize <= self.fm_bindings.len(), || format!("frontmatter slot count {fm_slots} exceeds binding count {}", self.fm_bindings.len()))?;
    check_max(fm_slots <= self.max_slots, || format!("frontmatter slot count {fm_slots} exceeds max_slots {}", self.max_slots))?;
    let max_allowed_slots = (fm_slots as u64).saturating_add((depth_limit as u64).saturating_add(1).saturating_mul(2)).min(u32::MAX as u64) as u32;
    check_max(self.max_slots <= max_allowed_slots, || format!("max_slots {} exceeds maximum {max_allowed_slots}", self.max_slots))?;
    for &sp in &self.prop_names {
      self.check_str_span(sp)?;
    }
    for comp in &self.components {
      self.check_str_span(comp.name)?;
    }
    let (mut has_host_call, mut expr_lit_bytes, mut min_credit) = (false, 0usize, Vec::<u64>::new());
    for &((start, end), static_fuel, prog_depth, prog_stack) in &self.expr_progs {
      let r = Self::check_op_range(self.expr_instrs.len(), (start, end), "expr_instrs")?;
      if !r.is_empty() && depth_limit == 0 {
        return Err(depth_err(0));
      }
      if usize::from(prog_depth) > depth_limit {
        return Err(depth_err(depth_limit));
      }
      check_max(usize::from(prog_stack) <= MAX_EXPR_STACK, || format!("expression stack depth {prog_stack} exceeds maximum of {MAX_EXPR_STACK}"))?;
      let slice = &self.expr_instrs[r];
      if !slice.is_empty() {
        min_credit.clear();
        min_credit.resize(slice.len(), u64::MAX);
        min_credit[0] = u64::from(static_fuel).saturating_mul(3).min(u64::MAX - 1);
      }
      for (pc, &instr) in slice.iter().enumerate() {
        match instr {
          ExprInstr::PushStr(sp) => {
            self.check_str_span(sp)?;
            expr_lit_bytes = expr_lit_bytes.saturating_add(sp.1 as usize);
          }
          ExprInstr::PushConst(idx) => check_max((idx as usize) < self.consts.len(), || format!("const index {idx} out of bounds (len {})", self.consts.len()))?,
          ExprInstr::LoadLocal(slot) => check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?,
          ExprInstr::LoadLocalField(slot, f) => {
            check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?;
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
          ExprInstr::OobErr(id) if max_depth.is_some() => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
          ExprInstr::StackOverflowErr if max_depth.is_some() => return Err(TemplateError::Codec(format!("expression stack depth exceeds maximum of {MAX_EXPR_STACK}"))),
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
            self.summary.3 = self.summary.3.saturating_add(1);
          }
          match op {
            ExecOp::StaticHtml(sp) => {
              self.prog.check_str_span(sp)?;
              self.est = self.est.saturating_add(sp.1 as usize);
              if track_html {
                self.validator.feed_chunk(self.prog.pool_str(sp));
              }
            }
            ExecOp::CspNonceAttr => self.est = self.est.saturating_add(40),
            ExecOp::WriteLocalField { slot, field, ctx, span } => {
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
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
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
              self.prog.check_expr_budget(fallback_prog, 3, 2)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::WriteLocalFieldTernary(idx) => {
              check_max((idx as usize) < self.prog.ternaries.len(), || format!("ternary index {idx} out of bounds (len {})", self.prog.ternaries.len()))?;
              let (slot, field, then_prog, else_prog, then_str, else_str, has_pre, ctx, span) = self.prog.ternaries[idx as usize];
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
              self.prog.check_str_span(field)?;
              self.prog.check_expr_budget(then_prog, 1, 2)?;
              self.prog.check_expr_budget(else_prog, 1, 2)?;
              self.prog.check_str_span(then_str)?;
              self.prog.check_str_span(else_str)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
              if has_pre && track_html && self.validator.is_clean() {
                let saved = self.validator.snapshot();
                for sp in [then_str, else_str] {
                  let mut st = saved;
                  if !scan_clean_html_chunk(self.prog.pool_str(sp), &mut st) || st != saved {
                    self.validator.mark_dirty();
                    break;
                  }
                }
              }
            }
            ExecOp::WriteExpr { prog_idx, ctx, span } => {
              self.prog.check_expr(prog_idx)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::BatchRun(idx) => {
              check_max(!in_batch, || "nested BatchRun op is not allowed".into())?;
              check_max((idx as usize) < self.prog.batches.len(), || format!("batch index {idx} out of bounds (len {})", self.prog.batches.len()))?;
              let (br, batch) = self.prog.batches[idx as usize];
              check_max(batch.straight_line, || "BatchRun must be marked straight-line".into())?;
              self.walk_range(br, depth, true, track_html)?;
              self.prog.verify_batch(br, batch)?;
            }
            ExecOp::Cond(idx) => {
              check_max((idx as usize) < self.prog.conds.len(), || format!("cond index {idx} out of bounds (len {})", self.prog.conds.len()))?;
              let (branches, else_range, default_span) = &self.prog.conds[idx as usize];
              self.prog.check_span(*default_span)?;
              let saved = self.validator.snapshot();
              for &(cprog, sp, brange) in branches {
                self.prog.check_expr(cprog)?;
                self.prog.check_span(sp)?;
                self.validator.restore(saved);
                self.walk_range(brange, depth + 1, false, track_html)?;
                if track_html && self.validator.snapshot() != saved {
                  self.validator.mark_dirty();
                }
              }
              self.validator.restore(saved);
              self.walk_range(*else_range, depth + 1, false, track_html)?;
              if track_html && self.validator.snapshot() != saved {
                self.validator.mark_dirty();
              }
              self.validator.restore(saved);
            }
            ExecOp::Loop(idx) => {
              self.summary.1 = true;
              check_max((idx as usize) < self.prog.loops.len(), || format!("loop index {idx} out of bounds (len {})", self.prog.loops.len()))?;
              let (iter_prog, item_slot, index_slot, span, body, else_range, _, batch) = self.prog.loops[idx as usize];
              self.prog.check_expr(iter_prog)?;
              self.prog.check_span(span)?;
              let max_slot = (self.fm_slots as u64).saturating_add((depth as u64 + 1) * 2).min(u32::MAX as u64 - 1) as u32;
              check_max(item_slot < max_slot && item_slot < self.prog.max_slots, || format!("loop item_slot {item_slot} out of bounds (max {max_slot})"))?;
              if let Some(is) = index_slot {
                check_max(is < max_slot && is < self.prog.max_slots, || format!("loop index_slot {is} out of bounds (max {max_slot})"))?;
              }
              let saved = self.validator.snapshot();
              self.walk_range(body, depth + 1, false, track_html)?;
              if track_html && self.validator.snapshot() != saved {
                self.validator.mark_dirty();
              }
              self.prog.verify_batch(body, batch)?;
              self.validator.restore(saved);
              self.walk_range(else_range, depth + 1, false, track_html)?;
              if track_html && self.validator.snapshot() != saved {
                self.validator.mark_dirty();
              }
              self.validator.restore(saved);
            }
            ExecOp::SanitizedAttr(idx) => {
              check_max((idx as usize) < self.prog.sanitized.len(), || format!("sanitized index {idx} out of bounds (len {})", self.prog.sanitized.len()))?;
              let (_, parts, span) = self.prog.sanitized[idx as usize];
              self.prog.check_span(span)?;
              self.est = self.est.saturating_add(32);
              if track_html && self.validator.in_unquoted_tag() {
                self.validator.mark_dirty();
              }
              self.walk_range(parts, depth + 1, false, false)?;
            }
            ExecOp::GuardedAttr(idx) => {
              check_max((idx as usize) < self.prog.guarded.len(), || format!("guarded index {idx} out of bounds (len {})", self.prog.guarded.len()))?;
              let (pq, quote, target, span) = self.prog.guarded[idx as usize];
              check_max(matches!(quote, '"' | '\''), || format!("guarded attr quote {quote:?} must be '\"' or '\\''"))?;
              self.prog.check_str_span(pq)?;
              let pq_str = self.prog.pool_str(pq);
              check_max(pq_str.ends_with(quote), || "guarded attr prefix must end with matching quote".into())?;
              self.prog.check_span(span)?;
              self.est = self.est.saturating_add((pq.1 as usize).saturating_add(1));
              if track_html && self.validator.is_clean() {
                let saved = self.validator.snapshot();
                if !saved.in_unquoted_tag() || pq_str.as_bytes().contains(&b'>') {
                  self.validator.mark_dirty();
                } else {
                  self.validator.feed_chunk(pq_str);
                  if !self.validator.is_clean() || !self.validator.in_quoted_attr() {
                    self.validator.mark_dirty();
                  } else {
                    self.validator.feed_chunk(if quote == '"' { "\"" } else { "'" });
                    if !self.validator.is_clean() || !self.validator.in_unquoted_tag() {
                      self.validator.mark_dirty();
                    }
                  }
                  self.validator.restore(saved);
                }
              }
              match target {
                GuardedTarget::Ref(r) => self.prog.check_sref(r)?,
                GuardedTarget::Parts(parts) => self.walk_range(parts, depth + 1, false, false)?,
              }
            }
            ExecOp::SlotOutlet(idx) => {
              check_max((idx as usize) < self.prog.slots.len(), || format!("slot index {idx} out of bounds (len {})", self.prog.slots.len()))?;
              let (name, fallback) = self.prog.slots[idx as usize];
              if let Some(n) = name {
                self.prog.check_str_span(n)?;
              }
              let saved = self.validator.snapshot();
              if track_html && !self.validator.is_root_data() {
                self.validator.mark_dirty();
              }
              self.validator.restore(CleanHtmlScanState::default());
              self.walk_range(fallback, depth + 1, false, track_html)?;
              if track_html && !self.validator.is_root_data() {
                self.validator.mark_dirty();
              }
              self.validator.restore(saved);
            }
            ExecOp::ComponentCall(idx) => {
              self.summary.2 = true;
              check_max((idx as usize) < self.prog.components.len(), || format!("component index {idx} out of bounds (len {})", self.prog.components.len()))?;
              let comp = &self.prog.components[idx as usize];
              self.summary.3 = self.summary.3.saturating_add(comp.props.len());
              for &(k, ref arg) in &comp.props {
                self.prog.check_str_span(k)?;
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
              if let Some(order) = &comp.prop_order {
                check_max(order.len() == comp.props.len(), || format!("component prop_order len {} does not match props len {}", order.len(), comp.props.len()))?;
                for &i in order {
                  check_max((i as usize) < comp.props.len(), || format!("component prop_order index {i} out of bounds (len {})", comp.props.len()))?;
                }
              }
              let saved = self.validator.snapshot();
              if track_html && !self.validator.is_root_data() {
                self.validator.mark_dirty();
              }
              for &(sname, srange, sbatch) in &comp.slots {
                self.prog.check_str_span(sname)?;
                self.validator.restore(CleanHtmlScanState::default());
                self.walk_range(srange, depth + 1, false, track_html)?;
                if track_html && !self.validator.is_root_data() {
                  self.validator.mark_dirty();
                }
                self.prog.verify_batch(srange, sbatch)?;
              }
              self.validator.restore(saved);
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
      summary: (has_host_call, false, false, self.fm_bindings.len().saturating_add(self.expr_progs.len())),
      est: expr_lit_bytes,
      validator: CleanHtmlValidator::default(),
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
