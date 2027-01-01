use super::{
  super::{
    EvalEnv, InlineSlots, MappedProps, NULL_VALUE, PendingSource, Props, Seg, SegBuf, SlotVal,
    expr::{encode_slot_props, eval_expr_prog, eval_simple_ref},
  },
  ChildTarget, ComponentSlot, Eval, EvalFrame, FrameScope, SlotScope, SlotState,
};
use crate::{
  cache::ScopeMap,
  error::{SourceSpan, TemplateError},
  ir::{CompiledTemplate, ComponentExec, ExecOp, ExecProgram, FastPropArg},
};
use cordis_ssr::TemplateValue;
use std::{borrow::Cow, cell::RefCell, collections::HashMap, path::Path, sync::Arc};

pub(super) const COMP_CACHE_SIZE: usize = 32;

#[derive(Clone, Copy)]
pub(super) struct CachedCall<'a> {
  prog_ptr: *const ExecProgram,
  scope_map_ptr: *const ScopeMap,
  allow_flat: bool,
  idx: u32,
  child: &'a CompiledTemplate,
  cprog: &'a ExecProgram,
  child_path: Option<&'a Path>,
  prop_map: [u8; 8],
  prop_len: u8,
  slot_map: [u8; 8],
  slot_len: u8,
}

#[derive(Clone, Copy)]
struct CompMiss<'a> {
  prog: &'a ExecProgram,
  idx: u32,
  cache_slot: usize,
  scope: FrameScope<'a>,
  allow_flat: bool,
  comp: &'a ComponentExec,
}

impl<'a> Eval<'_, 'a> {
  #[inline(never)]
  pub(super) fn exec_slot_buffered(&mut self, idx: u32, slot_idx: usize, slot_info: &ComponentSlot, frame: EvalFrame<'_>, slot_scope: &SlotScope<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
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
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf[start_pos..].to_owned(), buf_flags: out.buf_flags, segs: Vec::new() }))
        } else {
          let first_cost = match &out.segs[seg_idx] {
            Seg::Ready(s, _) => s.len().saturating_sub(start_pos),
            pending @ Seg::Pending(..) => pending.approx_len(),
          };
          let tail_cost = out.segs[seg_idx + 1..].iter().fold(0usize, |acc, seg| acc.saturating_add(seg.approx_len().max(1)));
          let total_cost = out.buf.len().saturating_add(first_cost).saturating_add(tail_cost).max(1);
          self.budget.charge_alloc(total_cost, SourceSpan::default())?;
          let first = match &out.segs[seg_idx] {
            Seg::Ready(s, flags) => (s.len() > start_pos).then(|| Seg::Ready(s[start_pos..].to_owned(), *flags)),
            pending @ Seg::Pending(..) => Some(pending.clone()),
          };
          SlotState::Buffered(Box::new(SegBuf { buf: out.buf.clone(), buf_flags: out.buf_flags, segs: first.into_iter().chain(out.segs[seg_idx + 1..].iter().cloned()).collect() }))
        };
        produced
      }
    };
    ((!handled).then(|| self.exec_slot_fallback(idx, frame, out)).transpose()?, Ok(())).1
  }
  #[inline(never)]
  pub(super) fn exec_slot_fallback(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let (name, fallback) = frame.prog.view().slots[idx as usize];
    let key = name.map_or("default", |n| frame.prog.pool_str(n));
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
      } else if let [ExecOp::StaticHtml(sp)] = &frame.prog.view().ops[fallback.0 as usize..fallback.1 as usize] {
        self.budget.charge_fuel(1, SourceSpan::default())?;
        (sp.1 > 0)
          .then(|| {
            self.budget.charge_alloc(sp.1 as usize, SourceSpan::default()).map(|()| Arc::new(SegBuf { buf: frame.prog.pool_str(*sp).to_owned(), buf_flags: frame.chunk_flags, segs: Vec::new() }))
          })
          .transpose()?
      } else {
        let tmp = self.eval_buffered(fallback, frame, SourceSpan::default(), false, true, true)?;
        (!tmp.is_empty()).then(|| Arc::new(tmp))
      };
      out.push_pending(self.budget, self.allow_async, fb, src)?;
    } else if fallback.0 < fallback.1 {
      self.depth += 1;
      let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_ops(&frame.prog.view().ops[fallback.0 as usize..fallback.1 as usize], frame, out));
      (self.depth -= 1, r?).1
    }
    Ok(())
  }
  #[inline]
  pub(super) fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut SegBuf) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, .. } = frame;
    let comp = &prog.view().components[idx as usize];
    if let Some(call) = self.ctx.resolved_plan.zip(plan_node).and_then(|(p, n)| p.call(n, idx)) {
      let ((template, program, path, child_idx), (prop_map, slot_map)) = call.into_parts();
      return self.dispatch_component_call(frame, comp, ChildTarget(template, program, path, Some(child_idx)), prop_map, slot_map, out);
    } else if self.ctx.resolved_plan.is_some() && plan_node.is_some() {
      return Err(TemplateError::Render(format!("component `<{}>` is not registered", prog.pool_str(comp.name))));
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    let allow_flat = !(self.ctx.scoped_components.is_some() && scope.0.is_some() && self.root_path != scope.0);
    let h = (prog_ptr as usize).wrapping_mul(0x9e37_79b9) ^ (idx as usize).wrapping_mul(0x517c_c1b7);
    let cache_slot = ((h >> 6) ^ h) & (COMP_CACHE_SIZE - 1);
    let (mut pbuf, mut sbuf) = ([u8::MAX; 8], [u8::MAX; 8]);
    let (target, plen, slen) = if let Some(h) =
      self.comp_cache.as_deref().and_then(|c| c[cache_slot].as_ref()).filter(|h| h.prog_ptr == prog_ptr && h.idx == idx && h.scope_map_ptr == scope_map_ptr && h.allow_flat == allow_flat)
    {
      (pbuf, sbuf) = (h.prop_map, h.slot_map);
      (ChildTarget(h.child, h.cprog, h.child_path, None), if comp.props.len() > 1 { h.prop_len } else { 0 }, if !comp.slots.is_empty() { h.slot_len } else { 0 })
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
    if target.1.view().single_use_slots {
      return self.dispatch_component_props(frame, comp, target, prop_map, Some(&SlotScope { prog: frame.prog, slots: &comp.slots, states: &[], slot_map, parent: frame }), out);
    }
    self.dispatch_component_buffered_slots(frame, comp, target, prop_map, slot_map, out)
  }
  #[inline(never)]
  fn dispatch_component_buffered_slots(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_map: Option<&[u8]>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let states = InlineSlots::<_, 4>::new_with(comp.slots.len(), size_of::<RefCell<SlotState>>(), || RefCell::new(SlotState::Unrendered), self.budget, SourceSpan::default())?;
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
    let resolve_flat = || {
      if let Some(sc) = self.ctx.scoped_components {
        sc.resolve_in_scope(self.ctx.components, None, true, name).map(|(p, t)| (p.map(Arc::as_ref), t.as_ref()))
      } else {
        self.ctx.components.get(name).map(|dt| (None, dt.as_ref()))
      }
    };
    let (child_path, child) = if allow_flat && self.ctx.components_overridden {
      resolve_flat()
    } else if let Some(sc) = self.ctx.scoped_components {
      sc.resolve_in_scope(self.ctx.components, scope.0.and_then(|p| sc.scope_map(p)), allow_flat, name).map(|(p, t)| (p.map(Arc::as_ref), t.as_ref()))
    } else {
      allow_flat.then(resolve_flat).flatten()
    }
    .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
    let cprog = child.exec_meta().0.as_ref();
    let (plen, slen) = prog.fill_call_maps(comp, cprog, pbuf, sbuf);
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.1.map_or(std::ptr::null(), std::ptr::from_ref));
    self.comp_cache.get_or_insert_with(|| Box::new([None; COMP_CACHE_SIZE]))[cache_slot] =
      Some(CachedCall { prog_ptr, scope_map_ptr, allow_flat, idx, child, cprog, child_path, prop_map: *pbuf, prop_len: plen, slot_map: *sbuf, slot_len: slen });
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
        eval_expr_prog(prog, *prog_idx, env, self.ctx.host_lookup(), self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  fn exec_component_inline_props<const N: usize>(
    &mut self, frame: EvalFrame<'_>, props: &[((u32, u32), FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let mut vals = [const { Cow::Borrowed(&NULL_VALUE) }; N];
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(frame.prog, v, frame.env, frame.env.slots)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps { program: frame.prog, entries: props, values: &vals[..props.len()], prop_map, sorted_order: None }), slot_scope, out)
  }
  fn exec_component_multi_props(
    &mut self, frame: EvalFrame<'_>, comp: &ComponentExec, target: ChildTarget<'_>, prop_map: Option<&[u8]>, slot_scope: Option<&SlotScope<'_>>, out: &mut SegBuf,
  ) -> Result<(), TemplateError> {
    let (props, slot_slice) = (comp.props.as_slice(), frame.env.slots);
    if !comp.has_dup_props {
      if props.len() <= 4 {
        return self.exec_component_inline_props::<4>(frame, props, target, prop_map, slot_scope, out);
      }
      if props.len() <= 8 {
        return self.exec_component_inline_props::<8>(frame, props, target, prop_map, slot_scope, out);
      }
      self.budget.charge_alloc(props.len().saturating_mul(size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
      let vals = props.iter().map(|(_, v)| self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)).collect::<Result<Vec<_>, _>>()?;
      return self.eval_child(target, Props::Mapped(&MappedProps { program: frame.prog, entries: props, values: &vals, prop_map, sorted_order: comp.prop_order.as_deref() }), slot_scope, out);
    }
    self.budget.charge_alloc(props.len().saturating_mul(size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
    let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
    let mut idx_map: Option<HashMap<&str, usize>> = (props.len() > 8).then(|| HashMap::with_capacity(props.len()));
    for &(kspan, ref v) in props {
      let (k, val) = (frame.prog.pool_str(kspan), self.resolve_fast_prop_arg(frame.prog, v, frame.env, slot_slice)?);
      if let Some(map) = idx_map.as_mut() {
        if let Some(&pos) = map.get(k) {
          pairs[pos].1 = val;
        } else {
          map.insert(k, pairs.len());
          pairs.push((k, val));
        }
      } else if let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) {
        *slot = val;
      } else {
        pairs.push((k, val));
      }
    }
    self.eval_child(target, Props::Slice(&pairs, idx_map.as_ref()), slot_scope, out)
  }
}
