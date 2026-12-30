mod component;
mod leaf;

use self::{
  component::{COMP_CACHE_SIZE, CachedCall},
  leaf::{LeafCtx, exec_leaf_op, exec_straight_line},
};
use super::{
  EvalCtx, EvalEnv, InlineSlots, Props, SegBuf, SlotVal, VmBudget,
  expr::{FastVal, eval_expr_prog, fill_slot_table, run_frontmatter, vm_err},
  html::{HtmlOut, write_guarded_str, write_sanitized_charged},
};
use crate::{
  cache::ScopeMap,
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BlockBatch, CompiledTemplate, DEFAULT_SLOT, ExecOp, ExecProgram, GuardedTarget, PropSchema},
};
use cordis_ssr::{TemplateChunkFlags, TemplateValue};
use std::{cell::RefCell, path::Path};

pub(super) enum SlotState {
  Unrendered,
  Empty,
  Buffered(Box<SegBuf>),
}

#[derive(Clone, Copy)]
pub(super) struct FrameScope<'a>(pub(super) Option<&'a Path>, pub(super) Option<&'a ScopeMap>);

#[derive(Clone, Copy)]
pub(super) struct EvalFrame<'a> {
  pub(super) prog: &'a ExecProgram,
  pub(super) chunk_flags: TemplateChunkFlags,
  pub(super) scope: FrameScope<'a>,
  pub(super) plan_node: Option<u32>,
  pub(super) env: &'a EvalEnv<'a, 'a>,
  pub(super) slots: Option<&'a SlotScope<'a>>,
}

pub(super) type ComponentSlot = ((u32, u32), (u32, u32), BlockBatch);

pub(super) struct SlotScope<'a> {
  pub(super) prog: &'a ExecProgram,
  pub(super) slots: &'a [ComponentSlot],
  pub(super) states: &'a [RefCell<SlotState>],
  pub(super) slot_map: Option<&'a [u8]>,
  pub(super) parent: EvalFrame<'a>,
}

impl<'a> SlotScope<'a> {
  #[inline(always)]
  fn find_lazy<'k>(&self, outlet_idx: u32, key: impl FnOnce() -> &'k str) -> Option<(usize, &'a ComponentSlot)> {
    let idx = if let Some(&mapped) = self.slot_map.and_then(|m| m.get(outlet_idx as usize)) {
      (mapped != u8::MAX).then_some(mapped as usize)?
    } else {
      let key = key();
      self.slots.iter().position(|s| s.0.1 as usize == key.len() && self.prog.pool_str(s.0) == key)?
    };
    Some((idx, &self.slots[idx]))
  }
}

#[derive(Clone, Copy)]
pub(super) struct ChildTarget<'a>(pub(super) &'a CompiledTemplate, pub(super) &'a ExecProgram, pub(super) Option<&'a Path>, pub(super) Option<u32>);

#[derive(Clone, Copy)]
pub(super) struct TplCall<'a> {
  pub(super) target: ChildTarget<'a>,
  pub(super) props: Props<'a>,
  pub(super) slots: Option<&'a SlotScope<'a>>,
}

pub(super) struct Eval<'b, 'a> {
  pub(super) budget: &'b mut VmBudget,
  pub(super) ctx: &'b EvalCtx<'a>,
  pub(super) root_path: Option<&'a Path>,
  pub(super) depth: usize,
  pub(super) op_depth: usize,
  pub(super) allow_async: bool,
  pub(super) raw_attr_mode: bool,
  pub(super) tag_has_nonce: bool,
  pub(super) scratch: SegBuf,
  comp_cache: Option<Box<[Option<CachedCall<'a>>; COMP_CACHE_SIZE]>>,
}

impl<'b, 'a> Eval<'b, 'a> {
  pub(super) fn new(budget: &'b mut VmBudget, ctx: &'b EvalCtx<'a>, root_path: Option<&'a Path>, allow_async: bool) -> Self {
    Self { budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, tag_has_nonce: false, scratch: SegBuf::default(), comp_cache: None }
  }
  #[inline(always)]
  pub(super) fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(vm_err(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    (self.op_depth -= 1, r).1
  }
  #[inline]
  pub(super) fn exec_maybe_batched(&mut self, range: (u32, u32), extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(extra_fuel + u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth)) {
      return exec_straight_line(frame.prog.ops_slice(range), frame.prog, frame.env, self.ctx.host_lookup(), self.budget, &mut out.buf, &mut self.tag_has_nonce);
    }
    (extra_fuel > 0).then(|| self.budget.charge_fuel(extra_fuel, SourceSpan::default())).transpose()?;
    self.exec_ops(frame.prog.ops_slice(range), frame, out)
  }
  pub(super) fn eval_buffered(&mut self, range: (u32, u32), frame: EvalFrame<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::take(&mut self.scratch);
    tmp.buf.clear();
    tmp.buf_flags = frame.chunk_flags;
    tmp.segs.clear();
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, allow_async), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_ops(frame.prog.ops_slice(range), frame, &mut tmp));
    (self.depth, self.allow_async, self.raw_attr_mode) = (self.depth - usize::from(bump_depth), prev_async, prev_raw);
    r.map(|()| tmp)
  }
  fn with_buffered_str<T>(
    &mut self, range: (u32, u32), frame: EvalFrame<'_>, out: &mut SegBuf, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered(range, frame, sp, true, false, false)?;
    let res = f(self, &tmp.buf, out);
    (self.scratch.buf.capacity() < tmp.buf.capacity()).then(|| self.scratch = tmp);
    res
  }
  #[inline(always)]
  pub(super) fn eval_child(&mut self, t: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(TplCall { target: t, props, slots }, out);
    self.depth -= 1;
    res
  }
  #[inline(always)]
  pub(super) fn eval_tpl(&mut self, call: TplCall<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, cur_path, plan_node) = call.target;
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let chunk_flags = tpl.chunk_flags();
    out.buf_flags = out.buf_flags.intersect(chunk_flags);
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    if prog.max_slots == 0
      && prog.fm_bindings.is_empty()
      && prog.root_batch.straight_line
      && !self.raw_attr_mode
      && self.budget.try_commit_batch(1 + u64::from(prog.root_batch.static_fuel), prog.root_batch.static_bytes as usize, usize::from(prog.root_batch.max_depth))
    {
      return exec_straight_line(
        prog.ops_slice(prog.root_range),
        prog,
        &EvalEnv { props: call.props, prop_schema, slots: &[], nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce },
        self.ctx.host_lookup(),
        self.budget,
        &mut out.buf,
        &mut self.tag_has_nonce,
      );
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    let scope = FrameScope(cur_path, (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten());
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv { props: call.props, prop_schema, slots: &[], nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce };
      return self.exec_ops(prog.ops_slice(prog.root_range), EvalFrame { prog, chunk_flags, scope, plan_node, env: &env, slots: call.slots }, out);
    }
    self.eval_tpl_with_slots(call, chunk_flags, scope, prop_schema, out)
  }
  #[inline(never)]
  fn eval_tpl_with_slots(&mut self, call: TplCall<'_>, chunk_flags: TemplateChunkFlags, scope: FrameScope<'_>, prop_schema: Option<&PropSchema>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, _, plan_node) = call.target;
    let mut fm = None;
    let mut table = InlineSlots::<SlotVal<'_>, 16>::new_with(prog.max_slots as usize, size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, SourceSpan::default())?;
    if !prog.fm_bindings.is_empty() {
      fm = Some(run_frontmatter(prog, tpl.fm_slots, call.props, prop_schema, (self.ctx.nonce, self.ctx.require_nonce), self.ctx.host_lookup(), self.budget)?);
    }
    if let Some(f) = fm.as_ref() {
      fill_slot_table(table.as_mut_slice(), f.as_slice());
    }
    let env = EvalEnv { props: call.props, prop_schema, slots: table.as_slice(), nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce };
    self.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, chunk_flags, scope, plan_node, env: &env, slots: call.slots }, out)
  }
  fn run_loop_slice<'s>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'s [TemplateValue], frame: EvalFrame<'s>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (_, item_slot, index_slot, _, body, _, est_body_bytes, batch) = frame.prog.loops[lp_idx as usize];
    if est_body_bytes > 0 {
      out.buf.reserve(slice.len().saturating_mul(est_body_bytes as usize).min(self.budget.alloc_remaining));
    }
    let mut table = InlineSlots::<SlotVal<'s>, 16>::new_with(frame.env.slots.len(), size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'s>] = table.as_mut_slice();
    slot_buf.copy_from_slice(frame.env.slots);
    let (item_idx, idx_slot, can_batch, body_ops) =
      (item_slot as usize, index_slot.map(|s| s as usize).filter(|&s| s < slot_buf.len()), batch.straight_line && !self.raw_attr_mode, frame.prog.ops_slice(body));
    let has_item = item_idx < slot_buf.len();
    self.with_op_depth(sp, |e| {
      let bind_iter = |slot_buf: &mut [SlotVal<'s>], idx: usize, elem: &'s TemplateValue| {
        if let Some(s) = idx_slot {
          slot_buf[s] = SlotVal::Int(idx as i64);
        }
        if has_item {
          slot_buf[item_idx] = SlotVal::Ref(elem);
        }
      };
      let mut i = 0;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, hosts, buf) = (frame.prog, e.ctx.host_lookup(), &mut out.buf);
            for elem in &slice[i..i + chunk] {
              bind_iter(slot_buf, i, elem);
              let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf, nonce: frame.env.nonce, require_nonce: frame.env.require_nonce };
              exec_straight_line(body_ops, prog, &iter_env, hosts, e.budget, buf, &mut e.tag_has_nonce)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        bind_iter(slot_buf, i, &slice[i]);
        let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf, nonce: frame.env.nonce, require_nonce: frame.env.require_nonce };
        e.exec_ops(body_ops, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  pub(super) fn exec_ops(&mut self, ops: &[ExecOp], frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let hosts = self.ctx.host_lookup();
    for &op in ops {
      match op {
        ExecOp::GuardedAttr(idx) if let (pq_sp, quote, GuardedTarget::Parts(parts), span) = prog.guarded[idx as usize] => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let pq = prog.pool_str(pq_sp);
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| {
            write_guarded_str(pq, quote, combined, combined.len(), &mut HtmlOut { budget: e.budget, prog, span, buf: &mut dst.buf })
          })?;
        }
        ExecOp::StaticHtml(_)
        | ExecOp::CspNonceAttr
        | ExecOp::CspNonceAttrIfMissing
        | ExecOp::CspNonceMark(_)
        | ExecOp::WriteLocalField { .. }
        | ExecOp::WriteRef { .. }
        | ExecOp::WriteLocalAddInt { .. }
        | ExecOp::WriteLocalFieldTernary(_)
        | ExecOp::WriteExpr { .. }
        | ExecOp::GuardedAttr(_) => exec_leaf_op::<false>(op, LeafCtx { prog, env, hosts, raw_attr: self.raw_attr_mode }, self.budget, &mut out.buf, &mut self.tag_has_nonce)?,
        ExecOp::BatchRun(idx) => {
          let (r, b) = prog.batches[idx as usize];
          self.exec_maybe_batched(r, 0, b, frame, out)?;
        }
        ExecOp::SanitizedAttr(idx) => {
          let (kind, parts, span) = (self.budget.charge_fuel(1, SourceSpan::default())?, prog.sanitized[idx as usize]).1;
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| {
            write_sanitized_charged(combined, kind, combined.len(), &mut HtmlOut { budget: e.budget, prog, span, buf: &mut dst.buf })
          })?;
        }
        ExecOp::Cond(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (branches, else_range, default_span) = &prog.conds[idx as usize];
          let mut target = (prog.span(*default_span), *else_range);
          for &(cprog, sp_idx, brange) in branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, brange);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_ops(prog.ops_slice(target.1), frame, out))?;
        }
        ExecOp::Loop(idx) => {
          let (iter_prog, _, _, span, _, else_range, _, _) = (self.budget.charge_fuel(1, SourceSpan::default())?, prog.loops[idx as usize]).1;
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, iter_prog, env, hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) => xs,
            FastVal::Owned(b) if let TemplateValue::List(xs) = b.as_ref() => xs,
            FastVal::Null => &[],
            o => return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() { self.with_op_depth(sp, |e| e.exec_ops(prog.ops_slice(else_range), frame, out))? } else { self.run_loop_slice(idx, sp, slice, frame, out)? }
        }
        ExecOp::SlotOutlet(idx) => {
          if let Some(slot_scope) = slots
            && let Some((slot_idx, slot_info)) = slot_scope.find_lazy(idx, || prog.slots[idx as usize].0.map_or(DEFAULT_SLOT, |n| prog.pool_str(n)))
          {
            if slot_scope.states.is_empty() {
              let (seg_idx, before) = (out.segs.len(), out.buf.len());
              if slot_info.2.straight_line
                && !self.raw_attr_mode
                && self.op_depth < self.ctx.limits.max_depth
                && self.budget.try_commit_batch(1 + u64::from(slot_info.2.static_fuel), slot_info.2.static_bytes as usize, usize::from(slot_info.2.max_depth))
              {
                exec_straight_line(slot_scope.parent.prog.ops_slice(slot_info.1), slot_scope.parent.prog, slot_scope.parent.env, hosts, self.budget, &mut out.buf, &mut self.tag_has_nonce)?;
              } else {
                self.budget.charge_fuel(1, SourceSpan::default())?;
                self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.1, 0, slot_info.2, slot_scope.parent, out))?;
              }
              (out.segs.len() == seg_idx && out.buf.len() == before).then(|| self.exec_slot_fallback(idx, frame, out)).transpose()?;
            } else {
              self.budget.charge_fuel(1, SourceSpan::default())?;
              self.exec_slot_buffered(idx, slot_idx, slot_info, frame, slot_scope, out)?;
            }
          } else {
            self.budget.charge_fuel(1, SourceSpan::default())?;
            self.exec_slot_fallback(idx, frame, out)?;
          }
        }
        ExecOp::ComponentCall(idx) => _ = (self.budget.charge_fuel(1, SourceSpan::default())?, self.exec_component_call(idx, frame, out)?),
      }
    }
    Ok(())
  }
}
