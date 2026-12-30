use super::{
  BinOp, BlockBatch, ComponentExec, DEFAULT_SLOT, EscapeContext, ExecOp, ExecProgram, ExprId, ExprInstr, ExprNode, FastPropArg, Frontmatter, GuardedTarget, IrOp, MAX_EXEC_BUILD_DEPTH,
  MAX_EXPR_INSTRS, MAX_EXPR_STACK, OpRange, PropArg, SimpleRef, StrSpan, WriteCtx, check_max, checked_u32, depth_err, push_table,
};
use crate::error::{SourceSpan, TemplateError};
use cordis_ssr::TemplateValue;
use std::collections::{HashMap, HashSet};

impl ExecProgram {
  pub(super) fn build(frontmatter: Option<&Frontmatter>, exprs: &[ExprNode], root_ops: &[IrOp], fm_slots: u32, est_pool: usize) -> Result<Self, TemplateError> {
    let mut prog = Self { pool: String::with_capacity(est_pool), max_slots: fm_slots, ..Self::default() };
    let mut prop_idx: Option<HashMap<String, u32>> = None;
    if let Some(fm) = frontmatter {
      prog.fm_bindings = fm.bindings.iter().map(|&(slot, expr, sp)| Ok((slot, prog.compile_expr(exprs, expr, &mut prop_idx)?, prog.push_span(sp)?))).collect::<Result<_, TemplateError>>()?;
    }
    let (range, _, batch) = prog.emit_block(exprs, root_ops, 0, &mut prop_idx)?;
    (prog.root_range, prog.root_batch) = (range, batch);
    prog.single_use_slots = if !prog.loops.is_empty() {
      false
    } else if prog.slots.len() <= 1 {
      true
    } else {
      let mut seen = HashSet::with_capacity(prog.slots.len());
      prog.slots.iter().all(|s| seen.insert(s.0.map_or(DEFAULT_SLOT, |n| prog.pool_str(n))))
    };
    Ok(prog)
  }
  fn intern_prop(&mut self, name: &str, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<u32, TemplateError> {
    if let Some(&idx) = prop_idx.as_ref().and_then(|m| m.get(name)) {
      return Ok(idx);
    }
    if prop_idx.is_none()
      && let Some(idx) = self.prop_names.iter().position(|&s| s.1 as usize == name.len() && self.pool_str(s) == name)
    {
      return Ok(idx as u32);
    }
    let entry = self.push_pool(name)?;
    let idx = push_table(&mut self.prop_names, entry, "prop name")?;
    if let Some(map) = prop_idx.as_mut() {
      map.insert(name.to_owned(), idx);
    } else if self.prop_names.len() > 8 {
      *prop_idx = Some(self.prop_names.iter().enumerate().map(|(i, &s)| (self.pool_str(s).to_owned(), i as u32)).collect());
    }
    Ok(idx)
  }
  fn push_pool(&mut self, s: &str) -> Result<StrSpan, TemplateError> {
    let (off, len) = (checked_u32(self.pool.len(), "string pool offset")?, checked_u32(s.len(), "string pool entry")?);
    let _ = off.checked_add(len).ok_or_else(|| TemplateError::Codec("string pool length exceeds u32::MAX".into()))?;
    (self.pool.push_str(s), Ok((off, len))).1
  }
  fn push_span(&mut self, sp: SourceSpan) -> Result<u32, TemplateError> {
    if sp == SourceSpan::default() { Ok(0) } else { push_table(&mut self.spans, sp, "span table").map(|i| i + 1) }
  }
  fn try_lower_simple_ref(&mut self, exprs: &[ExprNode], expr: ExprId, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<Option<SimpleRef>, TemplateError> {
    Ok(match exprs.get(expr.0 as usize) {
      Some(ExprNode::Local(slot)) => Some(SimpleRef::Local(*slot)),
      Some(ExprNode::Var(name)) => Some(SimpleRef::PropField(self.intern_prop(name, prop_idx)?, false)),
      Some(ExprNode::PropField(field)) => Some(SimpleRef::PropField(self.intern_prop(field, prop_idx)?, true)),
      Some(ExprNode::Field(base, field)) if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) => Some(SimpleRef::LocalField(*slot, self.push_pool(field)?)),
      _ => None,
    })
  }
  fn pre_render_literal(&mut self, val: &TemplateValue, ctx: WriteCtx) -> Result<Option<StrSpan>, TemplateError> {
    let quote = ctx == Some(EscapeContext::AttrUnquoted);
    if matches!(val, TemplateValue::Null) && !quote {
      return Ok(Some((0, 0)));
    }
    let mut tmp = if quote { "\"".to_owned() } else { String::new() };
    match (val, ctx) {
      (TemplateValue::Null, _) => {}
      (TemplateValue::Bool(b), _) => tmp.push_str(if *b { "true" } else { "false" }),
      (TemplateValue::Int(n), _) => crate::eval::push_i64_str(&mut tmp, *n),
      (TemplateValue::String(s), None) => tmp.push_str(s),
      (TemplateValue::String(s), Some(EscapeContext::Text)) => cordis_ssr::write_escaped_text(s, &mut tmp),
      (TemplateValue::String(s), Some(EscapeContext::AttrQuoted | EscapeContext::AttrUnquoted)) => cordis_ssr::write_escaped_attr(s, &mut tmp),
      _ => return Ok(None),
    }
    quote.then(|| tmp.push('"'));
    self.push_pool(&tmp).map(Some)
  }
  fn compile_expr(&mut self, exprs: &[ExprNode], root: ExprId, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<u32, TemplateError> {
    struct B<'a> {
      exprs: &'a [ExprNode],
      prog: &'a mut ExecProgram,
      prop_idx: &'a mut Option<HashMap<String, u32>>,
      instrs: Vec<ExprInstr>,
      cur: usize,
      max: usize,
      over: bool,
    }
    impl B<'_> {
      fn pc(&self) -> Result<u32, TemplateError> {
        checked_u32(self.instrs.len(), "expression instruction")
      }
      fn adj(&mut self, add: isize) {
        match self.cur.checked_add_signed(add) {
          Some(n) if n <= MAX_EXPR_STACK => (self.cur, self.max) = (n, self.max.max(n)),
          _ => self.over = true,
        }
      }
      fn leaf(&mut self, i: ExprInstr, d: u16) -> Result<(u32, u16), TemplateError> {
        ((self.adj(1), self.instrs.push(i)), Ok((1, d))).1
      }
      fn seq(&mut self, items: &[ExprId], d: u16) -> Result<(u32, u16), TemplateError> {
        items.iter().try_fold((0u32, d), |(fuel, md), &item| if self.over { Ok((1, d)) } else { self.emit(item, d).map(|(f, id_d)| (fuel.saturating_add(f), md.max(id_d))) })
      }
      fn guarded(&mut self, f: impl FnOnce(&mut Self) -> Result<(u32, u16), TemplateError>) -> Result<(), TemplateError> {
        let p = self.instrs.len();
        self.instrs.push(ExprInstr::BranchGuard(0, 0));
        let (fuel, md) = f(self)?;
        (self.instrs[p] = ExprInstr::BranchGuard(fuel, md), Ok(())).1
      }
      fn emit(&mut self, id: ExprId, depth: u16) -> Result<(u32, u16), TemplateError> {
        let d = depth.saturating_add(1);
        (usize::from(d) <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
        if self.over {
          return Ok((1, d));
        }
        check_max(self.prog.expr_instrs.len().saturating_add(self.instrs.len()) < MAX_EXPR_INSTRS, || format!("compiled expression bytecode exceeds maximum of {MAX_EXPR_INSTRS} instructions"))?;
        let Some(node) = self.exprs.get(id.0 as usize) else { return self.leaf(ExprInstr::OobErr(id.0), d) };
        match node {
          ExprNode::Literal(v) => {
            let instr = match v {
              TemplateValue::Null => ExprInstr::PushNull,
              TemplateValue::Bool(b) => ExprInstr::PushBool(*b),
              TemplateValue::Int(n) => ExprInstr::PushInt(*n),
              TemplateValue::Float(f) => ExprInstr::PushFloat(*f),
              TemplateValue::String(s) => ExprInstr::PushStr(self.prog.push_pool(s)?),
              other => ExprInstr::PushConst(push_table(&mut self.prog.consts, other.clone(), "constant pool")?),
            };
            self.leaf(instr, d)
          }
          ExprNode::Local(slot) => self.leaf(ExprInstr::LoadLocal(*slot), d),
          ExprNode::Var(name) | ExprNode::PropField(name) => {
            let pid = self.prog.intern_prop(name, self.prop_idx)?;
            self.leaf(ExprInstr::LoadPropField(pid, matches!(node, ExprNode::PropField(_))), d)
          }
          ExprNode::PropsMap => self.leaf(ExprInstr::LoadPropsMap, d),
          ExprNode::CspNonce => self.leaf(ExprInstr::LoadCspNonce, d),
          ExprNode::PropIndex(a) | ExprNode::Not(a) | ExprNode::Neg(a) => {
            let (f, md) = self.emit(*a, d)?;
            self.instrs.push(match node {
              ExprNode::PropIndex(_) => ExprInstr::PropIndex,
              ExprNode::Not(_) => ExprInstr::Not,
              _ => ExprInstr::Neg,
            });
            Ok((f.saturating_add(1), md.max(d)))
          }
          ExprNode::Field(base, field) => {
            let fspan = self.prog.push_pool(field)?;
            if let Some(ExprNode::Local(slot)) = self.exprs.get(base.0 as usize) {
              self.leaf(ExprInstr::LoadLocalField(*slot, fspan), d).map(|_| (2, d.saturating_add(1)))
            } else {
              let (bf, bd) = self.emit(*base, d)?;
              (self.instrs.push(ExprInstr::Field(fspan)), Ok((bf.saturating_add(1), bd.max(d)))).1
            }
          }
          ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
            let ((lf, ld), sc_pos) = (self.emit(*left, d)?, self.instrs.len());
            self.instrs.push(ExprInstr::ShortCircuit(*op == BinOp::Or, 0));
            self.adj(-1);
            self.guarded(|b| b.emit(*right, d))?;
            self.instrs[sc_pos] = ExprInstr::ShortCircuit(*op == BinOp::Or, self.pc()?);
            Ok((lf.saturating_add(1), ld.max(d)))
          }
          ExprNode::Binary { op, left, right }
            if let Some(ExprNode::Literal(TemplateValue::Int(rhs))) = self.exprs.get(right.0 as usize)
              && let Ok(imm) = i32::try_from(*rhs) =>
          {
            let rd = d.saturating_add(1);
            (usize::from(rd) <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
            let (lf, ld) = self.emit(*left, d)?;
            (self.instrs.push(ExprInstr::BinIntImm(*op, imm)), Ok((lf.saturating_add(2), ld.max(rd)))).1
          }
          ExprNode::Index(left, right) | ExprNode::Binary { left, right, .. } => {
            let ((lf, ld), (rf, rd)) = (self.emit(*left, d)?, self.emit(*right, d)?);
            self.adj(-1);
            self.instrs.push(if let ExprNode::Binary { op, .. } = node { ExprInstr::Bin(*op) } else { ExprInstr::Index });
            Ok((lf.saturating_add(rf).saturating_add(1), ld.max(rd).max(d)))
          }
          ExprNode::Ternary { cond, then_expr, else_expr } => {
            let ((cf, cd), jif_pos) = (self.emit(*cond, d)?, self.instrs.len());
            self.adj(-1);
            self.instrs.push(ExprInstr::JumpIfFalse(0));
            let saved = self.cur;
            self.guarded(|b| b.emit(*then_expr, d))?;
            let jmp_pos = self.instrs.len();
            self.instrs.push(ExprInstr::Jump(0));
            self.instrs[jif_pos] = ExprInstr::JumpIfFalse(self.pc()?);
            self.cur = saved;
            self.guarded(|b| b.emit(*else_expr, d))?;
            self.instrs[jmp_pos] = ExprInstr::Jump(self.pc()?);
            Ok((cf.saturating_add(1), cd.max(d)))
          }
          ExprNode::Call { name, args } => {
            let nspan = self.prog.push_pool(name)?;
            self.instrs.push(ExprInstr::CheckHost(nspan));
            if args.is_empty() {
              return self.leaf(ExprInstr::Call(nspan, 0), d);
            }
            ((self.guarded(|b| b.seq(args, d))?, self.adj(-(args.len() as isize - 1)), self.instrs.push(ExprInstr::Call(nspan, checked_u32(args.len(), "call argument")?))), Ok((1, d))).1
          }
          ExprNode::List(items) => {
            let (f, md) = self.seq(items, d)?;
            self.adj(if items.is_empty() { 1 } else { -(items.len() as isize - 1) });
            self.instrs.push(ExprInstr::MakeList(checked_u32(items.len(), "list item")?));
            Ok((f.saturating_add(1), md))
          }
        }
      }
    }
    let mut b = B { exprs, prog: self, prop_idx, instrs: Vec::with_capacity(8), cur: 0, max: 0, over: false };
    let (static_fuel, max_depth) = b.emit(root, 0)?;
    let (instrs, static_fuel, max_depth, max_stack) =
      if b.over || b.max > MAX_EXPR_STACK { (vec![ExprInstr::StackOverflowErr], 1, 1, 1) } else { (b.instrs, static_fuel, max_depth, b.max.max(1) as u16) };
    let start = checked_u32(self.expr_instrs.len(), "expression instruction")?;
    self.expr_instrs.extend(instrs);
    push_table(&mut self.expr_progs, ((start, checked_u32(self.expr_instrs.len(), "expression instruction")?), static_fuel, max_depth, max_stack), "expression program")
  }
  fn lower_write(&mut self, exprs: &[ExprNode], expr: ExprId, ctx: WriteCtx, span: u32, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<ExecOp, TemplateError> {
    if let Some(target) = self.try_lower_simple_ref(exprs, expr, prop_idx)? {
      return Ok(match target {
        SimpleRef::LocalField(slot, field) => ExecOp::WriteLocalField { slot, field, ctx, span },
        other => ExecOp::WriteRef { target: other, ctx, span },
      });
    }
    match exprs.get(expr.0 as usize) {
      Some(ExprNode::Binary { op: BinOp::Add, left, right })
        if let (Some(ExprNode::Local(slot)), Some(ExprNode::Literal(TemplateValue::Int(n)))) = (exprs.get(left.0 as usize), exprs.get(right.0 as usize))
          && let Ok(imm) = i32::try_from(*n) =>
      {
        Ok(ExecOp::WriteLocalAddInt { slot: *slot, imm, fallback_prog: self.compile_expr(exprs, expr, prop_idx)?, ctx, span })
      }
      Some(ExprNode::Ternary { cond, then_expr, else_expr })
        if let Some(ExprNode::Field(base, field)) = exprs.get(cond.0 as usize)
          && let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize)
          && let (Some(ExprNode::Literal(tv)), Some(ExprNode::Literal(ev))) = (exprs.get(then_expr.0 as usize), exprs.get(else_expr.0 as usize)) =>
      {
        let field = self.push_pool(field)?;
        let pre = self.pre_render_literal(tv, ctx)?.and_then(|ts| self.pre_render_literal(ev, ctx).transpose().map(|r| r.map(|es| (ts, es)))).transpose()?;
        let (then_str, else_str, has_pre) = pre.map_or(((0, 0), (0, 0), false), |(ts, es)| (ts, es, true));
        let (then_prog, else_prog) = (self.compile_expr(exprs, *then_expr, prop_idx)?, self.compile_expr(exprs, *else_expr, prop_idx)?);
        Ok(ExecOp::WriteLocalFieldTernary(push_table(&mut self.ternaries, (*slot, field, then_prog, else_prog, then_str, else_str, has_pre, ctx, span), "ternary op")?))
      }
      _ => Ok(ExecOp::WriteExpr { prog_idx: self.compile_expr(exprs, expr, prop_idx)?, ctx, span }),
    }
  }
  pub(super) fn straight_line_op_cost(&self, op: &ExecOp) -> Option<(u32, u32, u16)> {
    match *op {
      ExecOp::StaticHtml(span) => Some((1, span.1, 0)),
      ExecOp::CspNonceAttr | ExecOp::CspNonceAttrIfMissing => Some((1, 0, 0)),
      ExecOp::WriteLocalField { .. } => Some((3, 0, 2)),
      ExecOp::WriteRef { target, .. } => Some((target.fuel_and_depth().0, 0, target.fuel_and_depth().1)),
      ExecOp::WriteLocalAddInt { .. } => Some((4, 0, 2)),
      ExecOp::WriteLocalFieldTernary(_) => Some((5, 0, 2)),
      ExecOp::WriteExpr { prog_idx, .. } => Some((self.expr_progs[prog_idx as usize].1.saturating_add(1), 0, self.expr_progs[prog_idx as usize].2)),
      ExecOp::GuardedAttr(idx) if let GuardedTarget::Ref(r) = self.guarded[idx as usize].2 => Some((r.fuel_and_depth().0, 0, r.fuel_and_depth().1)),
      _ => None,
    }
  }
  fn batch_segments(&mut self, ops: Vec<ExecOp>) -> Result<Vec<ExecOp>, TemplateError> {
    let (mut out, mut i) = (Vec::with_capacity(ops.len()), 0usize);
    while i < ops.len() {
      let (mut seg, start) = (BlockBatch { straight_line: true, ..Default::default() }, i);
      while let Some((f, b, d)) = ops.get(i).and_then(|op| self.straight_line_op_cost(op)) {
        seg.add(f, b, d);
        i += 1;
      }
      if i - start >= 2 {
        let s = checked_u32(self.ops.len(), "exec op")?;
        self.ops.extend_from_slice(&ops[start..i]);
        out.push(ExecOp::BatchRun(push_table(&mut self.batches, ((s, checked_u32(self.ops.len(), "exec op")?), seg), "batch segment")?));
      } else if i > start {
        out.push(ops[start]);
      }
      ops.get(i).into_iter().for_each(|&op| (out.push(op), i += 1).1);
    }
    Ok(out)
  }
  fn emit_block(&mut self, exprs: &[ExprNode], ir_ops: &[IrOp], depth: usize, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<(OpRange, u32, BlockBatch), TemplateError> {
    (depth <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
    let (mut local_ops, mut est_bytes, mut batch) = (Vec::with_capacity(ir_ops.len()), 0u32, BlockBatch { straight_line: true, ..Default::default() });
    for op in ir_ops {
      let eop = match op {
        IrOp::StaticHtml(h) => {
          let span = self.push_pool(h)?;
          (est_bytes = est_bytes.saturating_add(span.1), batch.add(1, span.1, 0), ExecOp::StaticHtml(span)).2
        }
        IrOp::CspNonceAttr => (est_bytes = est_bytes.saturating_add(40), batch.add(1, 0, 0), ExecOp::CspNonceAttr).2,
        IrOp::CspNonceAttrIfMissing => (est_bytes = est_bytes.saturating_add(40), batch.add(1, 0, 0), ExecOp::CspNonceAttrIfMissing).2,
        IrOp::TextExpr { expr, span, .. } | IrOp::RawExpr { expr, span } => {
          let (ctx, sp) = (if let IrOp::TextExpr { context, .. } = op { Some(*context) } else { None }, self.push_span(*span)?);
          let e = self.lower_write(exprs, *expr, ctx, sp, prop_idx)?;
          est_bytes = est_bytes.saturating_add(match e {
            ExecOp::WriteLocalAddInt { .. } => 6,
            ExecOp::WriteLocalFieldTernary(idx) if self.ternaries[idx as usize].6 => self.ternaries[idx as usize].4.1.max(self.ternaries[idx as usize].5.1),
            _ if ctx == Some(EscapeContext::SrcsetAttr) => 84,
            _ if ctx == Some(EscapeContext::UrlAttr) => 36,
            _ => 18,
          });
          let (f, b, d) = self.straight_line_op_cost(&e).unwrap_or((1, 0, 0));
          (batch.add(f, b, d), e).1
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          (batch.straight_line, est_bytes) = (false, est_bytes.saturating_add(32));
          let (sp, (parts, _, _)) = (self.push_span(*span)?, self.emit_block(exprs, parts, depth + 1, prop_idx)?);
          ExecOp::SanitizedAttr(push_table(&mut self.sanitized, (*kind, parts, sp), "sanitized attr")?)
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          est_bytes = est_bytes.saturating_add(u32::try_from(prefix.len()).unwrap_or(u32::MAX)).saturating_add(14);
          let pq = self.push_pool(&format!("{prefix}{quote}"))?;
          let (target, sp) = if let [IrOp::TextExpr { expr, span: esp, .. }] = parts.as_slice()
            && let Some(r) = self.try_lower_simple_ref(exprs, *expr, prop_idx)?
          {
            let (f, md) = r.fuel_and_depth();
            (batch.add(f, 0, md), (GuardedTarget::Ref(r), self.push_span(*esp)?)).1
          } else {
            (batch.straight_line = false, (GuardedTarget::Parts(self.emit_block(exprs, parts, depth + 1, prop_idx)?.0), self.push_span(*span)?)).1
          };
          ExecOp::GuardedAttr(push_table(&mut self.guarded, (pq, *quote, target, sp), "guarded attr")?)
        }
        IrOp::Conditional { branches, else_ops } => {
          batch.straight_line = false;
          let default_span = branches.first().map_or(Ok(0), |&(_, sp, _)| self.push_span(sp))?;
          let b_exec = branches
            .iter()
            .map(|&(c, sp, ref b)| Ok((self.compile_expr(exprs, c, prop_idx)?, self.push_span(sp)?, self.emit_block(exprs, b, depth + 1, prop_idx)?.0)))
            .collect::<Result<Vec<_>, TemplateError>>()?;
          let else_range = self.emit_block(exprs, else_ops, depth + 1, prop_idx)?.0;
          ExecOp::Cond(push_table(&mut self.conds, (b_exec, else_range, default_span), "conditional op")?)
        }
        IrOp::Loop { iterable, item_slot, index_slot, span, body, else_ops } => {
          (batch.straight_line, self.max_slots) = (false, self.max_slots.max(item_slot.saturating_add(1)).max(index_slot.map_or(0, |s| s.saturating_add(1))));
          let (iterable_prog, sp) = (self.compile_expr(exprs, *iterable, prop_idx)?, self.push_span(*span)?);
          let ((body, est_body_bytes, batch), else_range) = (self.emit_block(exprs, body, depth + 1, prop_idx)?, self.emit_block(exprs, else_ops, depth + 1, prop_idx)?.0);
          ExecOp::Loop(push_table(&mut self.loops, (iterable_prog, *item_slot, *index_slot, sp, body, else_range, est_body_bytes, batch), "loop op")?)
        }
        IrOp::SlotOutlet { name, fallback } => {
          batch.straight_line = false;
          let (name, fallback) = (name.as_deref().map(|n| self.push_pool(n)).transpose()?, self.emit_block(exprs, fallback, depth + 1, prop_idx)?.0);
          ExecOp::SlotOutlet(push_table(&mut self.slots, (name, fallback), "slot outlet")?)
        }
        IrOp::ComponentCall { name, props, slots } => {
          batch.straight_line = false;
          let (name, mut has_dup_props, mut has_props_key, mut slot_est) = (self.push_pool(name)?, false, false, 0u32);
          let mut seen_props: Option<HashSet<&str>> = (props.len() > 8).then(|| HashSet::with_capacity(props.len()));
          let fast_props = props
            .iter()
            .enumerate()
            .map(|(i, (k, arg))| {
              has_props_key |= k == "props";
              has_dup_props |= seen_props.as_mut().map_or_else(|| props[..i].iter().any(|(prev, _)| prev == k), |set| !set.insert(k.as_str()));
              let farg = match arg {
                PropArg::Static(v) => FastPropArg::Static(v.clone()),
                PropArg::Expr { expr, span } => {
                  let sp = self.push_span(*span)?;
                  match self.try_lower_simple_ref(exprs, *expr, prop_idx)? {
                    Some(target) => FastPropArg::Ref { target, span: sp },
                    None => FastPropArg::Expr { prog_idx: self.compile_expr(exprs, *expr, prop_idx)?, span: sp },
                  }
                }
              };
              Ok((self.push_pool(k)?, farg))
            })
            .collect::<Result<Vec<_>, TemplateError>>()?;
          let prop_order = (!has_dup_props && fast_props.len() > 8).then(|| {
            let mut order: Vec<u32> = (0..fast_props.len() as u32).collect();
            order.sort_unstable_by(|&a, &b| self.pool_str(fast_props[a as usize].0).cmp(self.pool_str(fast_props[b as usize].0)));
            order.into_boxed_slice()
          });
          let slot_ranges = slots
            .iter()
            .map(|(sname, sops)| {
              let (sspan, (range, s_est, s_batch)) = (self.push_pool(sname)?, self.emit_block(exprs, sops, depth + 1, prop_idx)?);
              (slot_est = slot_est.saturating_add(s_est), Ok((sspan, range, s_batch))).1
            })
            .collect::<Result<Vec<_>, TemplateError>>()?;
          est_bytes = est_bytes.saturating_add(slot_est.saturating_add(64));
          ExecOp::ComponentCall(push_table(&mut self.components, ComponentExec { name, props: fast_props, prop_order, slots: slot_ranges, has_dup_props, has_props_key }, "component call")?)
        }
      };
      local_ops.push(eop);
    }
    if !batch.straight_line && local_ops.len() >= 2 {
      local_ops = self.batch_segments(local_ops)?;
    }
    let start_u32 = checked_u32(self.ops.len(), "exec op")?;
    if self.ops.is_empty() {
      self.ops = local_ops
    } else {
      self.ops.extend(local_ops)
    }
    Ok(((start_u32, checked_u32(self.ops.len(), "exec op")?), est_bytes, batch))
  }
}
