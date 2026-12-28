use super::{
  EvalCtx, EvalEnv, InlineSlots, MappedProps, NULL_VALUE, PendingSource, Props, Seg, SegBuf, SlotVal, VmBudget,
  expr::{FastVal, encode_slot_props, eval_expr_prog, eval_simple_ref, fill_slot_table, run_frontmatter, vm_err},
  html::{
    HtmlOut, push_i64_batched, slot_field_truthy_slow, write_escaped_fast, write_fast_val, write_guarded_simple, write_guarded_str, write_i64, write_null, write_raw_charged, write_sanitized_charged,
    write_slot_field_slow, write_str_ctx, write_val,
  },
};
use crate::{
  cache::ScopeMap,
  error::{SourceSpan, TemplateError, VmErrorKind},
  ir::{BlockBatch, CompiledTemplate, ComponentExec, DEFAULT_SLOT, EscapeContext, ExecOp, ExecProgram, FastPropArg, GuardedTarget, HostRegistry, PropSchema, SanitizedAttrKind, SimpleRef},
};
use cordis_ssr::TemplateValue;
use std::{borrow::Cow, cell::RefCell, collections::HashMap, path::Path, sync::Arc};

const COMP_CACHE_SIZE: usize = 32;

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
struct CachedCall<'a>(*const ExecProgram, *const ScopeMap, bool, u32, &'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, [u8; 8], u8, [u8; 8], u8);

#[derive(Clone, Copy)]
pub(super) struct ChildTarget<'a>(pub(super) &'a CompiledTemplate, pub(super) &'a ExecProgram, pub(super) Option<&'a Path>, pub(super) Option<u32>);

#[derive(Clone, Copy)]
pub(super) struct TplCall<'a> {
  pub(super) target: ChildTarget<'a>,
  pub(super) props: Props<'a>,
  pub(super) slots: Option<&'a SlotScope<'a>>,
}

struct CompMiss<'a> {
  prog: &'a ExecProgram,
  idx: u32,
  cache_slot: usize,
  scope: FrameScope<'a>,
  allow_flat: bool,
  comp: &'a ComponentExec,
}

#[derive(Clone, Copy)]
struct LeafCtx<'a, 'e> {
  prog: &'a ExecProgram,
  env: &'e EvalEnv<'a, 'e>,
  hosts: &'a HostRegistry,
  raw_attr: bool,
}

pub(super) struct Eval<'b, 'a> {
  budget: &'b mut VmBudget,
  ctx: &'b EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  scratch: SegBuf,
  comp_cache: Option<Box<[Option<CachedCall<'a>>; COMP_CACHE_SIZE]>>,
}

impl<'b, 'a> Eval<'b, 'a> {
  pub(super) fn new(budget: &'b mut VmBudget, ctx: &'b EvalCtx<'a>, root_path: Option<&'a Path>, allow_async: bool) -> Self {
    Self { budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::default(), comp_cache: None }
  }
  #[inline(always)]
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(vm_err(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    (self.op_depth -= 1, r).1
  }
  #[inline]
  fn exec_maybe_batched(&mut self, range: (u32, u32), extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if batch.straight_line && !self.raw_attr_mode && self.budget.try_commit_batch(extra_fuel + u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth)) {
      return exec_straight_line(frame.prog.ops_slice(range), frame.prog, frame.env, self.ctx.hosts, self.budget, &mut out.buf);
    }
    (extra_fuel > 0).then(|| self.budget.charge_fuel(extra_fuel, SourceSpan::default())).transpose()?;
    self.exec_ops(frame.prog.ops_slice(range), frame, out)
  }
  fn eval_buffered(&mut self, range: (u32, u32), frame: EvalFrame<'_>, sp: SourceSpan, raw_attr: bool, allow_async: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::take(&mut self.scratch);
    tmp.buf.clear();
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
  fn eval_child(&mut self, t: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut SegBuf) -> Result<(), TemplateError> {
    if t.1.max_slots == 0 && t.1.fm_bindings.is_empty() && t.0.prop_schema.is_empty() && self.depth < self.ctx.max_component_depth {
      self.budget.check_cancelled(SourceSpan::default())?;
      if t.1.root_batch.straight_line
        && !self.raw_attr_mode
        && self.budget.try_commit_batch(1 + u64::from(t.1.root_batch.static_fuel), t.1.root_batch.static_bytes as usize, usize::from(t.1.root_batch.max_depth))
      {
        return exec_straight_line(t.1.ops_slice(t.1.root_range), t.1, &EvalEnv { props, prop_schema: None, slots: &[] }, self.ctx.hosts, self.budget, &mut out.buf);
      }
      self.budget.charge_fuel(1, SourceSpan::default())?;
      let scope = FrameScope(t.2, (t.3.is_none() && !t.0.imports.is_empty()).then(|| self.ctx.scoped_components.zip(t.2).and_then(|(sc, p)| sc.scope_map(p))).flatten());
      self.depth += 1;
      let env = EvalEnv { props, prop_schema: None, slots: &[] };
      let res = self.exec_ops(t.1.ops_slice(t.1.root_range), EvalFrame { prog: t.1, scope, plan_node: t.3, env: &env, slots }, out);
      self.depth -= 1;
      return res;
    }
    self.depth += 1;
    let res = self.eval_tpl(TplCall { target: t, props, slots }, out);
    self.depth -= 1;
    res
  }
  #[inline]
  pub(super) fn eval_tpl(&mut self, call: TplCall<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, cur_path, plan_node) = call.target;
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    if prog.max_slots == 0
      && prog.fm_bindings.is_empty()
      && prog.root_batch.straight_line
      && !self.raw_attr_mode
      && self.budget.try_commit_batch(1 + u64::from(prog.root_batch.static_fuel), prog.root_batch.static_bytes as usize, usize::from(prog.root_batch.max_depth))
    {
      return exec_straight_line(prog.ops_slice(prog.root_range), prog, &EvalEnv { props: call.props, prop_schema, slots: &[] }, self.ctx.hosts, self.budget, &mut out.buf);
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    let scope = FrameScope(cur_path, (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.scope_map(p))).flatten());
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv { props: call.props, prop_schema, slots: &[] };
      return self.exec_ops(prog.ops_slice(prog.root_range), EvalFrame { prog, scope, plan_node, env: &env, slots: call.slots }, out);
    }
    self.eval_tpl_with_slots(call, scope, prop_schema, out)
  }
  #[inline(never)]
  fn eval_tpl_with_slots(&mut self, call: TplCall<'_>, scope: FrameScope<'_>, prop_schema: Option<&PropSchema>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let ChildTarget(tpl, prog, _, plan_node) = call.target;
    let fm = (!prog.fm_bindings.is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, call.props, prop_schema, self.ctx.hosts, self.budget)).transpose()?;
    let mut table = InlineSlots::<SlotVal<'_>, 16>::new_with(prog.max_slots as usize, std::mem::size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, SourceSpan::default())?;
    if let Some(f) = fm.as_ref() {
      fill_slot_table(table.as_mut_slice(), f.as_slice());
    }
    let env = EvalEnv { props: call.props, prop_schema, slots: table.as_slice() };
    self.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots: call.slots }, out)
  }
  fn run_loop_slice<'s>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'s [TemplateValue], frame: EvalFrame<'s>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (_, item_slot, index_slot, _, body, _, est_body_bytes, batch) = frame.prog.loops[lp_idx as usize];
    if est_body_bytes > 0 {
      out.buf.reserve(slice.len().saturating_mul(est_body_bytes as usize).min(self.budget.alloc_remaining));
    }
    let mut table = InlineSlots::<SlotVal<'s>, 16>::new_with(frame.env.slots.len(), std::mem::size_of::<SlotVal<'_>>(), SlotVal::default, self.budget, sp)?;
    let slot_buf: &mut [SlotVal<'s>] = table.as_mut_slice();
    slot_buf.copy_from_slice(frame.env.slots);
    let (item_idx, idx_slot, can_batch, body_ops) =
      (item_slot as usize, index_slot.map(|s| s as usize).filter(|&s| s < slot_buf.len()), batch.straight_line && !self.raw_attr_mode, frame.prog.ops_slice(body));
    let has_item = item_idx < slot_buf.len();
    self.with_op_depth(sp, |e| {
      let mut i = 0;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch(slice.len() - i, u64::from(batch.static_fuel), batch.static_bytes as usize, usize::from(batch.max_depth), sp)?;
          if chunk > 0 {
            let (prog, hosts, buf) = (frame.prog, e.ctx.hosts, &mut out.buf);
            for elem in &slice[i..i + chunk] {
              if let Some(s) = idx_slot {
                slot_buf[s] = SlotVal::Int(i as i64);
              }
              if has_item {
                slot_buf[item_idx] = SlotVal::Ref(elem);
              }
              let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf };
              exec_straight_line(body_ops, prog, &iter_env, hosts, e.budget, buf)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        if let Some(s) = idx_slot {
          slot_buf[s] = SlotVal::Int(i as i64);
        }
        if has_item {
          slot_buf[item_idx] = SlotVal::Ref(&slice[i]);
        }
        let iter_env = EvalEnv { props: frame.env.props, prop_schema: frame.env.prop_schema, slots: slot_buf };
        e.exec_ops(body_ops, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_ops(&mut self, ops: &[ExecOp], frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let hosts = self.ctx.hosts;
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
        | ExecOp::WriteLocalField { .. }
        | ExecOp::WriteRef { .. }
        | ExecOp::WriteLocalAddInt { .. }
        | ExecOp::WriteLocalFieldTernary(_)
        | ExecOp::WriteExpr { .. }
        | ExecOp::GuardedAttr(_) => exec_leaf_op::<false>(op, LeafCtx { prog, env, hosts, raw_attr: self.raw_attr_mode }, self.budget, &mut out.buf)?,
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
                exec_straight_line(slot_scope.parent.prog.ops_slice(slot_info.1), slot_scope.parent.prog, slot_scope.parent.env, hosts, self.budget, &mut out.buf)?;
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
  #[inline(never)]
  fn exec_slot_buffered(&mut self, idx: u32, slot_idx: usize, slot_info: &ComponentSlot, frame: EvalFrame<'_>, slot_scope: &SlotScope<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let cell = &slot_scope.states[slot_idx];
    let state = cell.borrow();
    let handled = match &*state {
      SlotState::Buffered(buf) => (out.append_from(buf, self.budget, self.allow_async)?, true).1,
      SlotState::Empty => false,
      SlotState::Unrendered => {
        drop(state);
        let (seg_idx, start_pos) = (out.segs.len(), out.buf.len());
        self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.1, 0, slot_info.2, slot_scope.parent, out))?;
        let produced = out.segs.len() != seg_idx || out.buf.len() != start_pos;
        *cell.borrow_mut() = if !produced {
          SlotState::Empty
        } else if out.segs.len() == seg_idx {
          self.budget.charge_alloc(out.buf.len() - start_pos, SourceSpan::default())?;
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf[start_pos..].to_owned(), segs: Vec::new() }))
        } else {
          let first_cost = match &out.segs[seg_idx] {
            Seg::Ready(s) => s.len().saturating_sub(start_pos),
            pending @ Seg::Pending(..) => pending.approx_len(),
          };
          let tail_cost = out.segs[seg_idx + 1..].iter().fold(0usize, |acc, seg| acc.saturating_add(seg.approx_len().max(1)));
          let total_cost = out.buf.len().saturating_add(first_cost).saturating_add(tail_cost).max(1);
          self.budget.charge_alloc(total_cost, SourceSpan::default())?;
          let first = match &out.segs[seg_idx] {
            Seg::Ready(s) => (s.len() > start_pos).then(|| Seg::Ready(s[start_pos..].to_owned())),
            pending @ Seg::Pending(..) => Some(pending.clone()),
          };
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf.clone(), segs: first.into_iter().chain(out.segs[seg_idx + 1..].iter().cloned()).collect() }))
        };
        produced
      }
    };
    ((!handled).then(|| self.exec_slot_fallback(idx, frame, out)).transpose()?, Ok(())).1
  }
  #[inline(never)]
  fn exec_slot_fallback(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (name, fallback) = frame.prog.slots[idx as usize];
    let key = name.map_or(DEFAULT_SLOT, |n| frame.prog.pool_str(n));
    let pending = if let Some(p) = self.ctx.async_slots.and_then(|m| m.get(key)) {
      Some(PendingSource::AsyncSlot(Arc::clone(p)))
    } else if let Some(s) = name.map(|n| frame.prog.pool_str(n))
      && let Some(r) = self.ctx.slot_resolver.filter(|r| r.has_provider_for(s))
    {
      Some(PendingSource::Resolver(r.clone(), Arc::<str>::from(s), encode_slot_props(frame.env, self.budget)?))
    } else {
      None
    };
    if let Some(src) = pending {
      let fb = if fallback.0 >= fallback.1 || !self.allow_async || self.depth >= self.ctx.max_component_depth {
        None
      } else if let [ExecOp::StaticHtml(sp)] = frame.prog.ops_slice(fallback) {
        self.budget.charge_fuel(1, SourceSpan::default())?;
        (sp.1 > 0).then(|| self.budget.charge_alloc(sp.1 as usize, SourceSpan::default()).map(|()| Arc::new(SegBuf { buf: frame.prog.pool_str(*sp).to_owned(), segs: Vec::new() }))).transpose()?
      } else {
        let tmp = self.eval_buffered(fallback, frame, SourceSpan::default(), false, true, true)?;
        (!tmp.is_empty()).then(|| Arc::new(tmp))
      };
      out.push_pending(self.budget, self.allow_async, fb, src)?;
    } else if fallback.0 < fallback.1 {
      self.depth += 1;
      let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_ops(frame.prog.ops_slice(fallback), frame, out));
      (self.depth -= 1, r?).1
    }
    Ok(())
  }
  fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, .. } = frame;
    let comp = &prog.components[idx as usize];
    if let Some((tpl, cprog, path, cnode, pm, sm)) = self.ctx.resolved_plan.zip(plan_node).and_then(|(p, n)| p.call(n, idx)) {
      return self.dispatch_component_call(frame, comp, ChildTarget(tpl, cprog, path, Some(cnode)), pm, sm, out);
    } else if self.ctx.resolved_plan.is_some() && plan_node.is_some() {
      return Err(TemplateError::Render(format!("component `<{}>` is not registered", prog.pool_str(comp.name))));
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    let allow_flat = !(self.ctx.scoped_components.is_some() && scope.0.is_some() && self.root_path != scope.0);
    let h = (prog_ptr as usize).wrapping_mul(0x9e37_79b9) ^ (idx as usize).wrapping_mul(0x517c_c1b7);
    let cache_slot = ((h >> 6) ^ h) & (COMP_CACHE_SIZE - 1);
    let (mut pbuf, mut sbuf) = ([u8::MAX; 8], [u8::MAX; 8]);
    let (target, plen, slen) = if let Some(h) = self.comp_cache.as_deref().and_then(|c| c[cache_slot].as_ref()).filter(|h| h.0 == prog_ptr && h.3 == idx && h.1 == scope_map_ptr && h.2 == allow_flat) {
      (pbuf, sbuf) = (h.7, h.9);
      (ChildTarget(h.4, h.5, h.6, None), if comp.props.len() > 1 { h.8 } else { 0 }, if !comp.slots.is_empty() { h.10 } else { 0 })
    } else {
      self.resolve_component_miss(CompMiss { prog, idx, cache_slot, scope, allow_flat, comp }, &mut pbuf, &mut sbuf)?
    };
    self.dispatch_component_call(frame, comp, target, (plen > 0).then_some(&pbuf[..plen as usize]), (slen > 0).then_some(&sbuf[..slen as usize]), out)
  }
  #[inline(always)]
  fn dispatch_component_call(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_map: Option<&[u8]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    if comp.slots.is_empty() {
      return self.dispatch_component_props(frame, comp, target, prop_map, None, out);
    }
    if target.1.single_use_slots {
      return self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: &[], slot_map, parent: frame }), out);
    }
    self.dispatch_component_buffered_slots(frame, comp, target, prop_map, slot_map, out)
  }
  #[inline(never)]
  fn dispatch_component_buffered_slots(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_map: Option<&[u8]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let states = InlineSlots::<_, 4>::new_with(comp.slots.len(), std::mem::size_of::<RefCell<SlotState>>(), || RefCell::new(SlotState::Unrendered), self.budget, SourceSpan::default())?;
    self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: states.as_slice(), slot_map, parent: frame }), out)
  }
  #[inline]
  fn dispatch_component_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    match comp.props.as_slice() {
      [] => self.eval_child(target, Props::Empty, slot_scope, out),
      [(k, v)] => {
        let val = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slots)?;
        self.eval_child(target, Props::Single(frame.prog.pool_str(*k), val.as_ref()), slot_scope, out)
      }
      _ => self.exec_component_multi_props(frame, comp, target, prop_map, slot_scope, out),
    }
  }
  #[cold]
  fn resolve_component_miss(&mut self, miss: CompMiss<'_>, pbuf: &mut [u8; 8], sbuf: &mut [u8; 8]) -> Result<(ChildTarget<'a>, u8, u8), TemplateError> {
    let CompMiss { prog, idx, cache_slot, scope, allow_flat, comp } = miss;
    let name = prog.pool_str(comp.name);
    let resolve_flat = || self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback(name, &dt.hash).map(Arc::as_ref)), dt.as_ref()));
    let (child_path, child) = if allow_flat && self.ctx.components_overridden {
      resolve_flat()
    } else if let Some(sc) = self.ctx.scoped_components {
      sc.resolve_in_scope(self.ctx.components, scope.0.and_then(|p| sc.scope_map(p)), allow_flat, name).map(|(p, t)| (p.map(Arc::as_ref), t.as_ref()))
    } else {
      allow_flat.then(resolve_flat).flatten()
    }
    .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
    let cprog = child.exec_program()?;
    let (plen, slen) = prog.fill_call_maps(comp, cprog, pbuf, sbuf);
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    self.comp_cache.get_or_insert_with(|| Box::new([None; COMP_CACHE_SIZE]))[cache_slot] =
      Some(CachedCall(prog_ptr, scope_map_ptr, allow_flat, idx, child, cprog, child_path, *pbuf, plen, *sbuf, slen));
    Ok((ChildTarget(child, cprog, child_path, None), plen, slen))
  }
  #[inline(always)]
  fn resolve_fast_prop_arg<'p, 'e>(&mut self, prog: &'p ExecProgram, arg: &'p FastPropArg, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>]) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'p: 'e,
  {
    match arg {
      FastPropArg::Static(s) => Ok(Cow::Borrowed(s)),
      FastPropArg::Ref { target, span } => Ok(match eval_simple_ref::<0, true>(self.budget, *target, prog, env, slot_slice, *span)? {
        SlotVal::Ref(v) => Cow::Borrowed(v),
        SlotVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
        SlotVal::Empty => Cow::Borrowed(&NULL_VALUE),
      }),
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  fn exec_mapped_stack<const N: usize>(
    &mut self, frame: EvalFrame<'_>, props: &[((u32, u32), FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let mut vals = [const { Cow::Borrowed(&NULL_VALUE) }; N];
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slots)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals[..props.len()], prop_map, None)), slot_scope, out)
  }
  fn exec_component_multi_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let (props, slot_slice) = (comp.props.as_slice(), frame.env.slots);
    if !comp.has_dup_props {
      return match props.len() {
        2 => self.exec_mapped_stack::<2>(frame, props, target, prop_map, slot_scope, out),
        3 => self.exec_mapped_stack::<3>(frame, props, target, prop_map, slot_scope, out),
        4 => self.exec_mapped_stack::<4>(frame, props, target, prop_map, slot_scope, out),
        5..=8 => self.exec_mapped_stack::<8>(frame, props, target, prop_map, slot_scope, out),
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let vals = props.iter().map(|(_, v)| self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)).collect::<Result<Vec<_>, _>>()?;
          self.eval_child(target, Props::Mapped(&MappedProps(frame.prog, props, &vals, prop_map, comp.prop_order.as_deref())), slot_scope, out)
        }
      };
    }
    self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
    let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
    if props.len() > 8 {
      let mut idx_map: HashMap<&str, usize> = HashMap::with_capacity(props.len());
      for &(kspan, ref v) in props {
        let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
        if let Some(&pos) = idx_map.get(k) {
          pairs[pos].1 = val;
        } else {
          idx_map.insert(k, pairs.len());
          pairs.push((k, val));
        }
      }
      return self.eval_child(target, Props::Slice(&pairs, Some(&idx_map)), slot_scope, out);
    }
    for &(kspan, ref v) in props {
      let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
      if let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) { *slot = val } else { pairs.push((k, val)) }
    }
    self.eval_child(target, Props::Slice(&pairs, None), slot_scope, out)
  }
}

#[inline]
fn exec_leaf_op<const FAST: bool>(op: ExecOp, lctx: LeafCtx<'_, '_>, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  let LeafCtx { prog, env, hosts, raw_attr } = lctx;
  let slot_slice = env.slots;
  let eff = |ctx| if FAST || !raw_attr { ctx } else { None };
  match op {
    ExecOp::StaticHtml(span) => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      if span.1 > 0 {
        (!FAST).then(|| budget.charge_alloc(span.1 as usize, SourceSpan::default())).transpose()?;
        buf.push_str(prog.pool_str(span));
      }
    }
    ExecOp::WriteLocalField { slot, field, ctx, span } => {
      let wctx = eff(ctx);
      if !FAST && !budget.try_commit_batch(3, 0, 2) {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(3, sp)?;
      }
      let out = &mut HtmlOut { budget, prog, span, buf };
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => match m.get(prog.pool_str(field)) {
          Some(TemplateValue::String(s)) => match wctx {
            Some(EscapeContext::Text) => write_escaped_fast::<false, false>(s, 0, out)?,
            Some(EscapeContext::AttrQuoted) => write_escaped_fast::<true, false>(s, 0, out)?,
            Some(EscapeContext::AttrUnquoted) => write_escaped_fast::<true, true>(s, 0, out)?,
            Some(EscapeContext::UrlAttr) => write_sanitized_charged(s, SanitizedAttrKind::Url, 0, out)?,
            _ => write_str_ctx(s, out, wctx, 0)?,
          },
          Some(TemplateValue::Int(n)) => write_i64(*n, out, wctx)?,
          Some(v) => write_val(wctx, v, out)?,
          None => write_null(out, wctx)?,
        },
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(out, wctx)?,
        other => write_slot_field_slow(other, field, wctx, out)?,
      }
    }
    ExecOp::WriteRef { target: SimpleRef::Local(slot), ctx: Some(EscapeContext::Text), span } if FAST => {
      let out = &mut HtmlOut { budget, prog, span, buf };
      match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::String(s)) => write_escaped_fast::<false, false>(s, 0, out)?,
        SlotVal::Int(n) | SlotVal::Ref(&TemplateValue::Int(n)) => push_i64_batched(n, out)?,
        SlotVal::Ref(v) => write_val(Some(EscapeContext::Text), v, out)?,
        SlotVal::Empty => {}
      }
    }
    ExecOp::WriteRef { target, ctx, span } => {
      let wctx = eff(ctx);
      let sv = if FAST { eval_simple_ref::<1, false>(budget, target, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, target, prog, env, slot_slice, span)? };
      let out = &mut HtmlOut { budget, prog, span, buf };
      match sv {
        SlotVal::Ref(v) => write_val(wctx, v, out)?,
        SlotVal::Int(n) => write_i64(n, out, wctx)?,
        SlotVal::Empty => write_null(out, wctx)?,
      }
    }
    ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
      let wctx = eff(ctx);
      let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Int(n) => Some(n),
        SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
        _ => None,
      };
      if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
        (!FAST).then(|| (budget.check_depth(2, prog.span(span)), budget.charge_fuel(4, prog.span(span)))).map(|(a, b)| a.and(b)).transpose()?;
        write_i64(sum, &mut HtmlOut { budget, prog, span, buf }, wctx)?;
      } else {
        (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
        let val = eval_expr_prog(prog, fallback_prog, env, hosts, budget, prog.span(span), FAST)?;
        write_fast_val(wctx, &val, &mut HtmlOut { budget, prog, span, buf })?;
      }
    }
    ExecOp::WriteLocalFieldTernary(idx) => {
      let (slot, field_sp, then_prog, else_prog, then_str, else_str, has_pre, ctx, span) = prog.ternaries[idx as usize];
      if !FAST {
        let sp = prog.span(span);
        budget.check_depth(2, sp)?;
        budget.charge_fuel(5, sp)?;
      }
      let truthy = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
        SlotVal::Ref(TemplateValue::Map(m)) => m.get(prog.pool_str(field_sp)).is_some_and(TemplateValue::is_truthy),
        SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
        other => slot_field_truthy_slow(other, field_sp, prog, span)?,
      };
      if has_pre && (FAST || !raw_attr) {
        let chosen = prog.pool_str(if truthy { then_str } else { else_str });
        if !chosen.is_empty() {
          write_raw_charged(chosen, false, &mut HtmlOut { budget, prog, span, buf })?;
        }
      } else {
        let val = eval_expr_prog(prog, if truthy { then_prog } else { else_prog }, env, hosts, budget, prog.span(span), true)?;
        write_fast_val(eff(ctx), &val, &mut HtmlOut { budget, prog, span, buf })?;
      }
    }
    ExecOp::WriteExpr { prog_idx, ctx, span } => {
      (!FAST).then(|| budget.charge_fuel(1, SourceSpan::default())).transpose()?;
      let val = eval_expr_prog(prog, prog_idx, env, hosts, budget, prog.span(span), FAST)?;
      write_fast_val(eff(ctx), &val, &mut HtmlOut { budget, prog, span, buf })?;
    }
    ExecOp::GuardedAttr(idx) => {
      let (pq_sp, quote, target, span) = prog.guarded[idx as usize];
      if let GuardedTarget::Ref(r) = target {
        let v = if FAST { eval_simple_ref::<1, false>(budget, r, prog, env, slot_slice, span)? } else { eval_simple_ref::<1, true>(budget, r, prog, env, slot_slice, span)? };
        write_guarded_simple(prog.pool_str(pq_sp), quote, v, &mut HtmlOut { budget, prog, span, buf })?;
      }
    }
    _ => {}
  }
  Ok(())
}

fn exec_straight_line(ops: &[ExecOp], prog: &ExecProgram, env: &EvalEnv<'_, '_>, hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut String) -> Result<(), TemplateError> {
  ops.iter().try_for_each(|&op| exec_leaf_op::<true>(op, LeafCtx { prog, env, hosts, raw_attr: false }, budget, buf))
}
