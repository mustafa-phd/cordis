use super::{
  AttrCollector, MAX_BLOCKING_DEPTH, Pend, PendingOutcome, StreamCore, SuspFut, To, assemble_sync_final, check_aborted,
  engine::{BoundaryOutcome, InFlight, PendingBoundary, resolve_boundary_outcome},
  in_order::InOrderMode,
  limit_err, make_to, remaining, validate_bootstrap, validate_opt_nonce,
  walk::{BufferedWalk, ErrorBoundaryDef, HeadState, Seg, WalkBudget, initial_capacity, segs_bytes, shell_bytes, walk_with_sink},
};
use crate::{
  error::SsrError,
  head::LinkHeaderSet,
  html::{ClientDirective, Html},
  response::{AbortRegistration, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, NoncePolicy, RenderOptions, TimeoutFuture, validate_identifier_prefix},
  scan::Html5Scanner,
};
use futures_util::stream::FuturesUnordered;
use std::{collections::VecDeque, prelude::v1::*};

type BlockingPendItem = (u64, Option<Html>, SuspFut);
async fn resolve_blocking_wave(pending: Vec<BlockingPendItem>, opts: &RenderOptions, to: To, in_error_boundary: bool) -> Result<Vec<Html>, SsrError> {
  check_aborted(opts.abort_signal.as_ref())?;
  let (wave_len, rem) = (pending.len(), remaining(to));
  let mut err_fbs = Vec::with_capacity(wave_len);
  let mut abort_reg = opts.abort_signal.clone().map(AbortRegistration::from);
  let mut inf = if wave_len <= 1 { InFlight::One(None) } else { InFlight::Many(FuturesUnordered::new()) };
  for (idx, (id, efb, fut)) in pending.into_iter().enumerate() {
    err_fbs.push(efb);
    inf.push(PendingBoundary::slot(idx as u64, TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2, None)));
  }
  let mut resolved: Vec<Html> = (0..wave_len).map(|_| Html::Empty).collect();
  while let Some((slot, res)) = inf.next_abortable(&mut abort_reg).await? {
    let idx = slot as usize;
    let fb = err_fbs.get_mut(idx).and_then(Option::take);
    let slot_res = match res {
      Ok(PendingOutcome::Slot(h)) => Ok(h),
      Ok(PendingOutcome::Deferred(_)) => return Err(SsrError::Codec("unexpected deferred outcome in blocking wave".into())),
      Err(e) => Err(e),
    };
    if let Err(e) = &slot_res
      && (matches!(e, SsrError::Limit(_)) || (in_error_boundary && (fb.is_none() || opts.error_mode == crate::response::ErrorMode::Strict)))
    {
      return Err(slot_res.err().unwrap_or(SsrError::Aborted));
    }
    resolved[idx] = match resolve_boundary_outcome(slot_res, fb, opts) {
      BoundaryOutcome::Node(n) => n,
      BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
      BoundaryOutcome::Strict(e) => return Err(e),
    };
  }
  Ok(resolved)
}
fn visit_html_children_mut<'a>(node: &'a mut Html, mut f: impl FnMut(&'a mut Html, bool) -> bool) -> bool {
  match node {
    Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) | Html::SuspenseList(_, _, ch) => ch.iter_mut().all(|c| f(c, false)),
    Html::Island(i) => if matches!(i.directive, Some(ClientDirective::Only(_))) { i.fallback.as_mut() } else { Some(&mut i.child) }.is_none_or(|c| f(c, false)),
    Html::ServerIsland(i) => f(&mut i.fallback, false) && i.slots.iter_mut().all(|(_, h)| f(h, false)),
    Html::Suspense(fb, err_fb, _) | Html::Postponed(_, fb, err_fb) => f(fb, true) && err_fb.as_mut().is_none_or(|e| f(e, true)),
    Html::ErrorBoundary(fb, ch) => f(ch, false) && f(fb, true),
    _ => true,
  }
}
#[derive(Default)]
struct BlockScan<'a> {
  bytes: usize,
  max_bytes: usize,
  total: u64,
  max_susp: u64,
  resolve_suspense: bool,
  targets: Vec<(&'a mut Html, bool)>,
  boundaries: Vec<(&'a mut Html, bool)>,
  pending: Vec<BlockingPendItem>,
  err: Option<SsrError>,
}
impl<'a> BlockScan<'a> {
  #[cold]
  #[inline(never)]
  fn fail(&mut self, what: &str, max: usize) -> bool {
    self.err = Some(limit_err(what, max));
    false
  }
  fn visit(&mut self, node: &'a mut Html, depth: usize, in_fb: bool) -> bool {
    if depth > MAX_BLOCKING_DEPTH {
      return self.fail("blocking traversal depth", MAX_BLOCKING_DEPTH);
    }
    let is_target = matches!(node, Html::Blocking(..)) || (self.resolve_suspense && matches!(node, Html::Suspense(..)));
    match node {
      Html::Blocking(err_fb, fut) | Html::Suspense(_, err_fb, fut) if is_target => {
        if self.total >= self.max_susp {
          return self.fail("suspense boundaries", self.max_susp as usize);
        }
        let id = self.total;
        self.total += 1;
        self.pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
        self.targets.push((node, in_fb));
        true
      }
      Html::ErrorBoundary(_, _) => {
        self.boundaries.push((node, in_fb));
        true
      }
      Html::Text(s) | Html::Raw(s) if !in_fb => {
        self.bytes = self.bytes.saturating_add(s.len());
        self.bytes <= self.max_bytes || self.fail("output bytes", self.max_bytes)
      }
      Html::TypedChunk(c) if !in_fb => {
        self.bytes = self.bytes.saturating_add(c.as_str().len());
        self.bytes <= self.max_bytes || self.fail("output bytes", self.max_bytes)
      }
      _ => visit_html_children_mut(node, |c, sub_fb| self.visit(c, depth + 1, in_fb || sub_fb)),
    }
  }
}
fn resolve_blocking_slice_scoped<'a>(
  root: &'a mut Html, opts: &'a RenderOptions, to: To, resolve_suspense: bool, in_error_boundary: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, SsrError>> + Send + 'a>> {
  Box::pin(async move {
    let mut scan =
      BlockScan { max_bytes: opts.max_output_bytes.unwrap_or(usize::MAX), max_susp: opts.max_suspense_boundaries.map_or(u64::MAX, |m| m as u64), resolve_suspense, ..BlockScan::default() };
    let (mut wave_depth, mut roots) = (0usize, vec![(root, false)]);
    loop {
      if !roots.into_iter().all(|(node, in_fb)| scan.visit(node, 0, in_fb)) {
        return Err(scan.err.unwrap_or(SsrError::Aborted));
      }
      if scan.pending.is_empty() && scan.boundaries.is_empty() {
        return Ok(scan.total);
      }
      wave_depth += 1;
      if wave_depth > MAX_BLOCKING_DEPTH {
        return Err(limit_err("blocking traversal depth", MAX_BLOCKING_DEPTH));
      }
      let mut next_roots = Vec::new();
      if !scan.pending.is_empty() {
        let resolved = resolve_blocking_wave(std::mem::take(&mut scan.pending), opts, to, in_error_boundary).await?;
        for ((t, in_fb), n) in std::mem::take(&mut scan.targets).into_iter().zip(resolved) {
          *t = n;
          next_roots.push((t, in_fb));
        }
      }
      for (eb_node, in_fb) in std::mem::take(&mut scan.boundaries) {
        let (fb, mut ch) = match eb_node {
          Html::ErrorBoundary(fb, ch) => (std::mem::replace(fb.as_mut(), Html::Empty), std::mem::replace(ch.as_mut(), Html::Empty)),
          _ => continue,
        };
        match resolve_blocking_slice_scoped(&mut ch, opts, to, resolve_suspense, true).await {
          Ok(cnt) => {
            scan.total = scan.total.saturating_add(cnt);
            if scan.total > scan.max_susp {
              return Err(limit_err("suspense boundaries", scan.max_susp as usize));
            }
            *eb_node = Html::ErrorBoundary(Box::new(fb), Box::new(ch));
          }
          Err(e @ (SsrError::Aborted | SsrError::Limit(_))) => return Err(e),
          Err(e) => {
            let _ = opts.notify_error_with_digest(&e);
            *eb_node = fb;
            next_roots.push((eb_node, in_fb));
          }
        }
      }
      roots = next_roots;
    }
  })
}
pub(super) async fn resolve_blocking_slice_inner(root: &mut Html, opts: &RenderOptions, to: To, resolve_suspense: bool) -> Result<u64, SsrError> {
  resolve_blocking_slice_scoped(root, opts, to, resolve_suspense, false).await
}
pub(super) async fn resolve_blocking_slice(root: &mut Html, opts: &RenderOptions, to: To) -> Result<u64, SsrError> {
  resolve_blocking_slice_inner(root, opts, to, false).await
}

type SlotScanners = Vec<(u64, Box<Html5Scanner>)>;
struct AsyncCommonPayload {
  hs: HeadState,
  segs: Vec<Seg>,
  pend: Pend,
  blocked_slots: Vec<u64>,
  slot_scanners: SlotScanners,
  error_boundaries: Vec<ErrorBoundaryDef>,
  has_island: bool,
}
struct AsyncHeadPayload {
  out: String,
  attrs: [AttrCollector; 2],
  common: AsyncCommonPayload,
}
enum AsyncRender {
  Head(Box<AsyncHeadPayload>),
  Body(Box<AsyncCommonPayload>),
}
pub(super) fn walk_sync(
  nodes: impl IntoIterator<Item = Html>, out: &mut String, has_island: &mut bool, (elem_nonce, require_nonce): (Option<&str>, bool), budget: &mut WalkBudget, bw: &mut BufferedWalk,
) {
  if elem_nonce.is_some() || require_nonce {
    walk_with_sink::<_, _, _, true>(nodes, out, has_island, (elem_nonce, require_nonce), budget, bw, ());
  } else {
    walk_with_sink::<_, _, _, false>(nodes, out, has_island, (None, false), budget, bw, ());
  }
}
fn render_to_string_sync_pass(html: Html, opts: Option<&RenderOptions>) -> Result<Result<String, AsyncRender>, SsrError> {
  check_aborted(opts.and_then(|o| o.abort_signal.as_ref()))?;
  if let Some(o) = opts {
    validate_identifier_prefix(o.identifier_prefix.as_deref())?;
  }
  let (nonce, max_output_bytes, max_suspense_boundaries) =
    opts.map_or((None, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES)), |o| (o.nonce.as_deref(), o.max_output_bytes, o.max_suspense_boundaries));
  let has_bootstrap = opts.is_some_and(RenderOptions::has_bootstrap);
  opts.map_or(Ok(()), validate_bootstrap)?;
  let (elem_nonce, mut out, mut has_island) = (validate_opt_nonce(nonce)?, String::with_capacity(initial_capacity(&html)), false);
  let require_nonce = opts.is_some_and(|o| o.nonce_policy == NoncePolicy::PerRequest) && elem_nonce.is_none();
  let mut bw = BufferedWalk { hoist_head: true, ..BufferedWalk::default() };
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  if let Some(o) = opts {
    budget = budget.with_server_island_opts(o);
  }
  walk_sync([html], &mut out, &mut has_island, (elem_nonce, require_nonce), &mut budget, &mut bw);
  budget.check_err()?;
  if !bw.in_order {
    let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&bw.hs.shell), bw.hs.hoisted.finish(None));
    if let Some(o) = opts.filter(|o| o.emit_link_headers && (!hoisted_nodes.is_empty() || has_bootstrap)) {
      LinkHeaderSet::default().collect(Some(&hoisted_nodes), &o.bootstrap_scripts, &o.bootstrap_modules, &[], |hdr| {
        o.response.append_validated_link_header(hdr);
      });
    }
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    if !hoisted_nodes.is_empty() {
      let mut hbw = BufferedWalk::default();
      budget.reset_context();
      budget.set_base_bytes(pre_len.saturating_add(out.len()));
      walk_sync(hoisted_nodes, &mut head_html, &mut has_island, (elem_nonce, require_nonce), &mut budget, &mut hbw);
      budget.check_err()?;
      if hbw.in_order {
        hbw.segs.extend((!head_html.is_empty()).then_some(Seg::Html(head_html)));
        return Ok(Err(AsyncRender::Head(Box::new(AsyncHeadPayload {
          out,
          attrs: root_attrs,
          common: AsyncCommonPayload {
            hs: bw.hs,
            segs: hbw.segs,
            pend: hbw.pend,
            blocked_slots: hbw.blocked_slots,
            slot_scanners: hbw.slot_scanners,
            error_boundaries: hbw.error_boundaries,
            has_island,
          },
        }))));
      }
    }
    return assemble_sync_final(bw.hs.shell, head_html, out, &root_attrs, has_island, opts, budget.saw_raw).map(Ok);
  }
  bw.segs.extend((!out.is_empty()).then_some(Seg::Html(out)));
  Ok(Err(AsyncRender::Body(Box::new(AsyncCommonPayload {
    hs: bw.hs,
    segs: bw.segs,
    pend: bw.pend,
    blocked_slots: bw.blocked_slots,
    slot_scanners: bw.slot_scanners,
    error_boundaries: bw.error_boundaries,
    has_island,
  }))))
}
#[cold]
async fn render_to_string_async_tail(outcome: AsyncRender, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let owned = opts.cloned().unwrap_or_else(|| RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
  let id_prefix = validate_identifier_prefix(owned.identifier_prefix.as_deref())?.to_owned();
  let to = make_to(&owned);
  let mut core = StreamCore::from_owned(owned, 0, to, id_prefix);
  let (mut io, shell, mut attrs, head) = match outcome {
    AsyncRender::Head(state) => {
      let AsyncHeadPayload { out, attrs, common: AsyncCommonPayload { mut hs, segs: hsegs, pend: hpend, blocked_slots: hblocked, slot_scanners: hscanners, error_boundaries: hebs, has_island } } =
        *state;
      let _ = hs.hoisted.finish(Some(&mut core.head_keys));
      core.register_buffered_pending(hpend, true, &hblocked, hscanners, hebs);
      let mut io = InOrderMode::from_blocking(HeadState::default(), has_island, segs_bytes(&hsegs));
      io.out = out;
      (io, hs.shell, attrs, Err(VecDeque::from(hsegs)))
    }
    AsyncRender::Body(state) => {
      let AsyncCommonPayload { hs, segs, pend, blocked_slots: blocked, slot_scanners: scanners, error_boundaries: ebs, has_island } = *state;
      core.synthesize_links_with(Some(hs.hoisted.as_ref()));
      core.synthesize_links_from_segs(&segs, &[]);
      core.register_buffered_pending(pend, false, &blocked, scanners, ebs);
      let mut io = InOrderMode::from_blocking(hs, has_island, segs_bytes(&segs));
      let (mut q, mut out) = (VecDeque::from(segs), String::new());
      io.drain_to_completion(&mut core, &mut q, &mut out, true, None).await?;
      io.out = out;
      let (shell, attrs, head) = io.prepare_head_flush(&mut core)?;
      (io, shell, attrs, head)
    }
  };
  let head_html = match head {
    Ok(h) => h,
    Err(mut hq) => {
      let mut h = String::new();
      io.drain_to_completion(&mut core, &mut hq, &mut h, false, Some(&mut attrs)).await?;
      h
    }
  };
  Ok(io.finish_head_chunk(&mut core, shell, attrs, head_html, true, None)?.unwrap_or_default())
}
pub(super) async fn render_to_string_opt(html: Html, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  match render_to_string_sync_pass(html, opts)? {
    Ok(s) => Ok(s),
    Err(pending) => Box::pin(render_to_string_async_tail(pending, opts)).await,
  }
}
