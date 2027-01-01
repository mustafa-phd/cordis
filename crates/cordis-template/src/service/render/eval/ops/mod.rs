mod component;
mod leaf;

use self::{
  component::{COMP_CACHE_SIZE, CachedCall},
  leaf::{LeafCtx, StraightLine, exec_leaf_op, exec_straight_line, exec_straight_line_with_alloc},
};
use super::{
  EvalCtx, EvalEnv, InlineSlots, Props, SegBuf, SlotVal, VmBudget,
  expr::{FastVal, eval_expr_prog, fill_slot_table, run_frontmatter, vm_err},
  html::{HtmlOut, write_guarded_str, write_sanitized_charged},
};
use crate::{
  cache::ScopeMap,
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BlockBatch, CompiledTemplate, EscapeContext, ExecOp, ExecProgram, GuardedExec, GuardedTarget, PropSchema, SimpleRef},
};
use cordis_ssr::{TemplateChunkFlags, TemplateValue};
use std::{cell::RefCell, path::Path};

enum SlotState {
  Unrendered,
  Empty,
  Buffered(Box<SegBuf>),
}

#[derive(Clone, Copy)]
struct FrameScope<'a>(Option<&'a Path>, Option<&'a ScopeMap>);

#[derive(Clone, Copy)]
struct EvalFrame<'a> {
  prog: &'a ExecProgram,
  chunk_flags: TemplateChunkFlags,
  scope: FrameScope<'a>,
  plan_node: Option<u32>,
  env: &'a EvalEnv<'a, 'a>,
  slots: Option<&'a SlotScope<'a>>,
}

type ComponentSlot = ((u32, u32), (u32, u32), BlockBatch);

pub(super) struct SlotScope<'a> {
  prog: &'a ExecProgram,
  slots: &'a [ComponentSlot],
  states: &'a [RefCell<SlotState>],
  slot_map: Option<&'a [u8]>,
  parent: EvalFrame<'a>,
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
  budget: &'b mut VmBudget,
  ctx: &'b EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  tag_has_nonce: bool,
  scratch: SegBuf,
  comp_cache: Option<Box<[Option<CachedCall<'a>>; COMP_CACHE_SIZE]>>,
}

impl<'b, 'a> Eval<'b, 'a> {
  pub(super) fn new(budget: &'b mut VmBudget, ctx: &'b EvalCtx<'a>, root_path: Option<&'a Path>, allow_async: bool) -> Self {
    Self { budget, ctx, root_path, depth: 0, allow_async, raw_attr_mode: false, tag_has_nonce: false, scratch: SegBuf::empty(), comp_cache: None }
  }
  #[inline(always)]
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    self.budget.enter_depth(sp)?;
    let r = f(self);
    self.budget.exit_depth();
    r
  }
  #[inline]
  fn exec_maybe_batched(&mut self, range: (u32, u32), extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ops = &frame.prog.view().ops[range.0 as usize..range.1 as usize];
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(extra_fuel + u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth)) {
      let mut st = StraightLine {
        prog: frame.prog,
        pool: frame.prog.pool(),
        env: frame.env,
        hosts: self.ctx.host_lookup(),
        budget: self.budget,
        buf: &mut out.buf,
        tag_has_nonce: &mut self.tag_has_nonce,
        loop_item: None,
        loop_index: None,
      };
      return exec_straight_line(ops, &mut st);
    }
    (extra_fuel > 0).then(|| self.budget.charge_fuel(extra_fuel, SourceSpan::default())).transpose()?;
    self.exec_ops(ops, frame, out)
  }
  fn eval_buffered(&mut self, range: (u32, u32), frame: EvalFrame<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::take(&mut self.scratch);
    tmp.buf.clear();
    tmp.buf_flags = frame.chunk_flags;
    tmp.segs.clear();
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, allow_async), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_ops(&frame.prog.view().ops[range.0 as usize..range.1 as usize], frame, &mut tmp));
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
  fn eval_child(&mut self, t: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if self.depth >= self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    self.budget.enter_depth(SourceSpan::default())?;
    self.depth += 1;
    let res = self.eval_tpl(TplCall { target: t, props, slots }, out);
    self.depth -= 1;
    self.budget.exit_depth();
    res
  }
  #[inline(always)]
  pub(super) fn eval_tpl(&mut self, call: TplCall<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, cur_path, plan_node) = call.target;
    if self.budget.has_cancel() {
      self.budget.check_cancelled(SourceSpan::default())?;
    }
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let chunk_flags = tpl.chunk_flags();
    out.buf_flags = out.buf_flags.intersect(chunk_flags);
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let pv = prog.view();
    if pv.max_slots == 0
      && pv.fm_bindings.is_empty()
      && pv.root_batch.straight_line
      && !self.raw_attr_mode
      && self.budget.try_commit_batch(1 + u64::from(pv.root_batch.static_fuel), pv.root_batch.static_bytes as usize, usize::from(pv.root_batch.max_depth))
    {
      let env = EvalEnv { props: call.props, prop_schema, slots: &[], nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce };
      let mut st = StraightLine {
        prog,
        pool: prog.pool(),
        env: &env,
        hosts: self.ctx.host_lookup(),
        budget: self.budget,
        buf: &mut out.buf,
        tag_has_nonce: &mut self.tag_has_nonce,
        loop_item: None,
        loop_index: None,
      };
      return exec_straight_line(&pv.ops[pv.root_range.0 as usize..pv.root_range.1 as usize], &mut st);
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    let scope = FrameScope(cur_path, (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten());
    if pv.max_slots == 0 && pv.fm_bindings.is_empty() {
      let env = EvalEnv { props: call.props, prop_schema, slots: &[], nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce };
      return self.exec_ops(&pv.ops[pv.root_range.0 as usize..pv.root_range.1 as usize], EvalFrame { prog, chunk_flags, scope, plan_node, env: &env, slots: call.slots }, out);
    }
    self.eval_tpl_with_slots(call, chunk_flags, scope, prop_schema, out)
  }
  #[inline(never)]
  fn eval_tpl_with_slots(&mut self, call: TplCall<'_>, chunk_flags: TemplateChunkFlags, scope: FrameScope<'_>, prop_schema: Option<&PropSchema>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, _, plan_node) = call.target;
    let pv = prog.view();
    let mut fm = None;
    let mut table = InlineSlots::<SlotVal<'_>, 16>::new_with(pv.max_slots as usize, size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, SourceSpan::default())?;
    if !pv.fm_bindings.is_empty() {
      fm = Some(run_frontmatter(prog, tpl.fm_slots, call.props, prop_schema, (self.ctx.nonce, self.ctx.require_nonce), self.ctx.host_lookup(), self.budget)?);
    }
    if let Some(f) = fm.as_ref() {
      fill_slot_table(table.as_mut_slice(), f.as_slice());
    }
    let env = EvalEnv { props: call.props, prop_schema, slots: table.as_slice(), nonce: self.ctx.nonce, require_nonce: self.ctx.require_nonce };
    self.exec_maybe_batched(pv.root_range, 0, pv.root_batch, EvalFrame { prog, chunk_flags, scope, plan_node, env: &env, slots: call.slots }, out)
  }
  fn run_loop_slice<'s>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'s [TemplateValue], frame: EvalFrame<'s>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let lp = frame.prog.view().loops[lp_idx as usize];
    if lp.est_body_bytes > 0 {
      let rem_iters = self.budget.limits.max_loop_iterations.saturating_sub(self.budget.loop_iterations);
      let rem_out = self.ctx.max_output_bytes.map_or(usize::MAX, |m| m.saturating_sub(out.buf.len()));
      let reserve = slice.len().min(rem_iters).saturating_mul(lp.est_body_bytes as usize).min(self.budget.alloc_remaining).min(rem_out);
      if reserve > 0 {
        out.buf.reserve(reserve);
      }
    }
    let mut table = InlineSlots::<SlotVal<'s>, 16>::new_with(frame.env.slots.len(), size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'s>] = table.as_mut_slice();
    slot_buf.copy_from_slice(frame.env.slots);
    let (item_idx, idx_slot, can_batch, body_ops) = (
      lp.item_slot as usize,
      lp.index_slot.map(|s| s as usize).filter(|&s| s < slot_buf.len()),
      lp.batch.straight_line && !self.raw_attr_mode,
      &frame.prog.view().ops[lp.body.0 as usize..lp.body.1 as usize],
    );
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
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(lp.batch.static_fuel), lp.batch.static_bytes as usize, usize::from(lp.batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, pool, hosts, buf) = (frame.prog, frame.prog.pool(), e.ctx.host_lookup(), &mut out.buf);
            let mut alloc_rem = e.budget.alloc_remaining;
            let idx_slot_u32 = idx_slot.map(|s| s as u32);
            for elem in &slice[i..i + chunk] {
              bind_iter(slot_buf, i, elem);
              let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf, nonce: frame.env.nonce, require_nonce: frame.env.require_nonce };
              let mut st = StraightLine {
                prog,
                pool,
                env: &iter_env,
                hosts,
                budget: e.budget,
                buf,
                tag_has_nonce: &mut e.tag_has_nonce,
                loop_item: has_item.then_some((lp.item_slot, elem)),
                loop_index: idx_slot_u32.map(|s| (s, i as i64)),
              };
              if let Err(err) = exec_straight_line_with_alloc(body_ops, &mut st, &mut alloc_rem) {
                e.budget.alloc_remaining = alloc_rem;
                return Err(err);
              }
              i += 1;
            }
            e.budget.alloc_remaining = alloc_rem;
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
  fn exec_ops(&mut self, ops: &[ExecOp], frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let pv = prog.view();
    let hosts = self.ctx.host_lookup();
    for &op in ops {
      match op {
        ExecOp::GuardedAttr(idx) if let GuardedExec { prefix_quote: pq_sp, quote, target: GuardedTarget::Parts(parts), span } = pv.guarded[idx as usize] => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let pq = prog.pool_str(pq_sp);
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| {
            write_guarded_str(pq, quote, combined, combined.len(), &mut HtmlOut { budget: e.budget, prog, span, buf: &mut dst.buf })
          })?;
        }
        ExecOp::StaticHtml(span) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          if span.1 > 0 {
            self.budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
            out.buf.push_str(prog.pool_str(span));
          }
        }
        ExecOp::WriteRef { target: SimpleRef::PropField(idx, _), ctx: Some(EscapeContext::Text), .. } if !self.raw_attr_mode => {
          let name = prog.pool_str(pv.prop_names[idx as usize]);
          let val = match env.props {
            Props::Root(m) => m.get(name),
            Props::Single(k, v) if k == name => Some(v),
            _ => None,
          };
          if let Some(TemplateValue::String(s)) = val
            && self.budget.try_commit_batch(2, 0, 1)
            && s.len().saturating_mul(6) <= self.budget.alloc_remaining
          {
            if !s.is_empty() {
              let before = out.buf.len();
              cordis_ssr::write_escaped_text(s, &mut out.buf);
              self.budget.alloc_remaining -= out.buf.len() - before;
            }
          } else {
            exec_leaf_op::<false>(op, LeafCtx { prog, env, hosts, raw_attr: false }, self.budget, &mut out.buf, &mut self.tag_has_nonce)?;
          }
        }
        ExecOp::CspNonceAttr
        | ExecOp::CspNonceAttrIfMissing
        | ExecOp::CspNonceMark(_)
        | ExecOp::WriteLocalField { .. }
        | ExecOp::WriteRef { .. }
        | ExecOp::WriteLocalAddInt { .. }
        | ExecOp::WriteLocalFieldTernary(_)
        | ExecOp::WriteExpr { .. }
        | ExecOp::GuardedAttr(_) => exec_leaf_op::<false>(op, LeafCtx { prog, env, hosts, raw_attr: self.raw_attr_mode }, self.budget, &mut out.buf, &mut self.tag_has_nonce)?,
        ExecOp::BatchRun(idx) => {
          let (r, b) = pv.batches[idx as usize];
          self.exec_maybe_batched(r, 0, b, frame, out)?;
        }
        ExecOp::SanitizedAttr(idx) => {
          let (kind, parts, span) = (self.budget.charge_fuel(1, SourceSpan::default())?, pv.sanitized[idx as usize]).1;
          self.with_buffered_str(parts, frame, out, prog.span(span), |e, combined, dst| {
            write_sanitized_charged::<false>(combined, kind, combined.len(), &mut HtmlOut { budget: e.budget, prog, span, buf: &mut dst.buf })
          })?;
        }
        ExecOp::Cond(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (branches, else_range, default_span) = &pv.conds[idx as usize];
          let mut target = (prog.span(*default_span), *else_range);
          for &(cprog, sp_idx, brange) in branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, brange);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_ops(&pv.ops[target.1.0 as usize..target.1.1 as usize], frame, out))?;
        }
        ExecOp::Loop(idx) => {
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let lp = pv.loops[idx as usize];
          let sp = prog.span(lp.span);
          let val = eval_expr_prog(prog, lp.iterable_prog, env, hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) => xs,
            FastVal::Owned(b) if let TemplateValue::List(xs) = b.as_ref() => xs,
            FastVal::Null => &[],
            o => return Err(vm_err(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() {
            self.with_op_depth(sp, |e| e.exec_ops(&pv.ops[lp.else_range.0 as usize..lp.else_range.1 as usize], frame, out))?
          } else {
            self.run_loop_slice(idx, sp, slice, frame, out)?
          }
        }
        ExecOp::SlotOutlet(idx) => {
          if let Some(slot_scope) = slots
            && let Some((slot_idx, slot_info)) = slot_scope.find_lazy(idx, || pv.slots[idx as usize].0.map_or("default", |n| prog.pool_str(n)))
          {
            out.buf_flags = out.buf_flags.intersect(slot_scope.parent.chunk_flags);
            if slot_scope.states.is_empty() {
              let (seg_idx, before) = (out.segs.len(), out.buf.len());
              if slot_info.2.straight_line
                && !self.raw_attr_mode
                && self.budget.depth < self.ctx.limits.max_depth
                && self.budget.try_commit_batch(1 + u64::from(slot_info.2.static_fuel), slot_info.2.static_bytes as usize, usize::from(slot_info.2.max_depth).saturating_add(1))
              {
                self.budget.depth += 1;
                let mut st = StraightLine {
                  prog: slot_scope.parent.prog,
                  pool: slot_scope.parent.prog.pool(),
                  env: slot_scope.parent.env,
                  hosts,
                  budget: self.budget,
                  buf: &mut out.buf,
                  tag_has_nonce: &mut self.tag_has_nonce,
                  loop_item: None,
                  loop_index: None,
                };
                let res = exec_straight_line(&slot_scope.parent.prog.view().ops[slot_info.1.0 as usize..slot_info.1.1 as usize], &mut st);
                self.budget.exit_depth();
                res?;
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
