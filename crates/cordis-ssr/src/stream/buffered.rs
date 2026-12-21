//! Buffered `render_to_string` engine with wave-ordered nested `Suspense` resolution.

use std::borrow::Cow;

use futures_util::future::{BoxFuture, join_all};

use crate::escape::{is_void_tag, valid_name, write_escaped_attr, write_escaped_text};
use crate::head::HeadCollector;
use crate::html::{FALLBACK, Html, SsrError};

use super::options::{ErrorMode, RenderOptions};
use super::timeout::{RenderDeadline, await_with_timeout, effective_timeout};
use super::write::{estimate_html_size, splice_head_markup, write_island_open};

enum BufferedPiece {
    Static(String),
    Slot(usize),
    HeadSlot,
}

#[derive(Default)]
enum HeadInsertion {
    #[default]
    None,
    /// Byte offset into the initial `current` buffer (and thus into `root_pieces[0]` if flushed).
    OffsetInFirstStatic(usize),
    /// A `BufferedPiece::HeadSlot` was pushed into `pieces`.
    Slot,
}

struct BufferedPending {
    id: u64,
    slot_idx: usize,
    error_fallback: Option<Box<Html>>,
    content: BoxFuture<'static, Result<Html, SsrError>>,
}

struct BufferedWriteCtx<'a> {
    head_collector: Option<&'a mut HeadCollector>,
    head_insertion: Option<&'a mut HeadInsertion>,
    pieces: &'a mut Vec<BufferedPiece>,
    slot_arena: &'a mut Vec<Vec<BufferedPiece>>,
    wave: &'a mut Vec<BufferedPending>,
    next_id: &'a mut u64,
    collect_head_tag: bool,
}

/// Synchronously walks an [`Html`] tree for buffered rendering, writing static
/// markup directly into `current` and collecting only `Suspense` futures into an
/// indexed slot arena with zero per-node `BoxFuture` allocations.
fn write_buffered(html: Html, current: &mut String, ctx: &mut BufferedWriteCtx<'_>) {
    match html {
        Html::Empty => {}
        Html::Text(t) => write_escaped_text(&t, current),
        Html::Raw(r) => current.push_str(&r),
        Html::Fragment(items) => {
            for item in items {
                write_buffered(item, current, ctx);
            }
        }
        Html::Head(items) => {
            if let Some(hc) = ctx.head_collector.as_deref_mut() {
                hc.extend(items);
            } else {
                let prev_collect = ctx.collect_head_tag;
                ctx.collect_head_tag = false;
                for item in items {
                    write_buffered(item, current, ctx);
                }
                ctx.collect_head_tag = prev_collect;
            }
        }
        Html::Element(e) => {
            if !valid_name(e.tag) {
                for child in e.children {
                    write_buffered(child, current, ctx);
                }
                return;
            }
            current.push('<');
            current.push_str(e.tag);
            for (name, value) in &e.attrs {
                if !valid_name(name) {
                    continue;
                }
                current.push(' ');
                current.push_str(name);
                if let Some(v) = value {
                    current.push_str("=\"");
                    write_escaped_attr(v, current);
                    current.push('"');
                }
            }
            current.push('>');
            if is_void_tag(e.tag) {
                return;
            }
            if ctx.collect_head_tag
                && e.tag.eq_ignore_ascii_case("head")
                && let Some(hc) = ctx.head_collector.as_deref_mut()
            {
                hc.extend(e.children);
                if let Some(insertion) = ctx.head_insertion.as_deref_mut()
                    && matches!(insertion, HeadInsertion::None)
                {
                    if ctx.pieces.is_empty() {
                        *insertion = HeadInsertion::OffsetInFirstStatic(current.len());
                    } else {
                        if !current.is_empty() {
                            ctx.pieces
                                .push(BufferedPiece::Static(std::mem::take(current)));
                        }
                        ctx.pieces.push(BufferedPiece::HeadSlot);
                        *insertion = HeadInsertion::Slot;
                    }
                }
                current.push_str("</");
                current.push_str(e.tag);
                current.push('>');
                return;
            }
            for child in e.children {
                write_buffered(child, current, ctx);
            }
            current.push_str("</");
            current.push_str(e.tag);
            current.push('>');
        }
        Html::Island {
            name,
            props,
            directive,
            children,
        } => {
            write_island_open(&name, &props, directive.as_ref(), current);
            let prev_collect = ctx.collect_head_tag;
            ctx.collect_head_tag = false;
            write_buffered(*children, current, ctx);
            ctx.collect_head_tag = prev_collect;
            current.push_str("</cordis-island>");
        }
        Html::Suspense {
            error_fallback,
            content,
            ..
        } => {
            if !current.is_empty() {
                ctx.pieces
                    .push(BufferedPiece::Static(std::mem::take(current)));
            }
            let id = *ctx.next_id;
            *ctx.next_id += 1;
            let slot_idx = ctx.slot_arena.len();
            ctx.slot_arena.push(Vec::new());
            ctx.pieces.push(BufferedPiece::Slot(slot_idx));
            ctx.wave.push(BufferedPending {
                id,
                slot_idx,
                error_fallback,
                content,
            });
        }
    }
}

fn render_head_collector_buffered(head_collector: HeadCollector) -> String {
    if head_collector.is_empty() {
        return String::new();
    }
    let nodes = head_collector.into_vec();
    let est: usize = nodes.iter().map(estimate_html_size).sum();
    let mut head_buf = String::with_capacity(est);
    let mut dummy_pieces = Vec::new();
    let mut dummy_arena = Vec::new();
    let mut dummy_wave = Vec::new();
    let mut dummy_id = 0u64;
    let mut ctx = BufferedWriteCtx {
        head_collector: None,
        head_insertion: None,
        pieces: &mut dummy_pieces,
        slot_arena: &mut dummy_arena,
        wave: &mut dummy_wave,
        next_id: &mut dummy_id,
        collect_head_tag: false,
    };
    for node in nodes {
        write_buffered(node, &mut head_buf, &mut ctx);
    }
    head_buf
}

fn assemble_with_head(current: String, head_buf: &str, head_close_offset: Option<usize>) -> String {
    if head_buf.is_empty() {
        return current;
    }
    let pos = head_close_offset.or_else(|| current.find("</head>"));
    let mut out = String::with_capacity(current.len() + head_buf.len());
    match pos {
        Some(pos) => {
            out.push_str(&current[..pos]);
            out.push_str(head_buf);
            out.push_str(&current[pos..]);
        }
        None => {
            out.push_str(head_buf);
            out.push_str(&current);
        }
    }
    out
}

/// Renders complete HTML to a `String`, awaiting all nested `Suspense` boundaries.
///
/// Uses [`ErrorMode::Fallback`] so any failed or timed-out boundary renders its
/// fallback markup.
pub async fn render_to_string(html: Html) -> String {
    match render_to_string_with_options(html, &RenderOptions::default()).await {
        Ok(s) => s,
        Err(_) => unreachable!("ErrorMode::Fallback never returns Err"),
    }
}

/// Renders complete HTML to a `String` using the provided [`RenderOptions`].
///
/// Pure synchronous trees (without `Suspense`) complete on the first poll with
/// zero `BoxFuture` allocations and zero `join_all` calls.
///
/// Under [`ErrorMode::Strict`], returns the first deferred error in tree order.
pub async fn render_to_string_with_options(
    html: Html,
    options: &RenderOptions,
) -> Result<String, SsrError> {
    let mut current = String::with_capacity(estimate_html_size(&html));
    let mut head_collector = HeadCollector::new();
    let mut head_insertion = HeadInsertion::None;
    let mut root_pieces = Vec::new();
    let mut slot_arena = Vec::new();
    let mut wave = Vec::new();
    let mut next_id = 0u64;

    {
        let mut ctx = BufferedWriteCtx {
            head_collector: Some(&mut head_collector),
            head_insertion: Some(&mut head_insertion),
            pieces: &mut root_pieces,
            slot_arena: &mut slot_arena,
            wave: &mut wave,
            next_id: &mut next_id,
            collect_head_tag: true,
        };
        write_buffered(html, &mut current, &mut ctx);
    }

    if wave.is_empty() {
        let head_buf = render_head_collector_buffered(head_collector);
        let head_close_offset = match head_insertion {
            HeadInsertion::OffsetInFirstStatic(offset) => Some(offset),
            HeadInsertion::None | HeadInsertion::Slot => None,
        };
        return Ok(assemble_with_head(current, &head_buf, head_close_offset));
    }

    if !current.is_empty() {
        root_pieces.push(BufferedPiece::Static(current));
    }

    let deadline = RenderDeadline::new(options.render_timeout);

    while !wave.is_empty() {
        let remaining = deadline.remaining();
        let futs = wave.into_iter().map(|slot| {
            let limit = effective_timeout(options.boundary_timeout, remaining);
            let id = slot.id;
            let slot_idx = slot.slot_idx;
            let error_fallback = slot.error_fallback;
            let content = slot.content;
            async move {
                let res = await_with_timeout(content, limit, id).await;
                (slot_idx, error_fallback, res)
            }
        });
        let results = join_all(futs).await;

        let mut next_wave = Vec::new();

        for (slot_idx, error_fallback, result) in results {
            let resolved_html = match result {
                Ok(node) => node,
                Err(err) => match options.error_mode {
                    ErrorMode::Strict => return Err(err),
                    ErrorMode::Fallback => error_fallback
                        .map(|b| *b)
                        .unwrap_or_else(|| Html::Raw(Cow::Borrowed(FALLBACK))),
                },
            };

            let mut sub_buf = String::with_capacity(estimate_html_size(&resolved_html));
            let mut sub_pieces = Vec::new();
            {
                let mut ctx = BufferedWriteCtx {
                    head_collector: Some(&mut head_collector),
                    head_insertion: None,
                    pieces: &mut sub_pieces,
                    slot_arena: &mut slot_arena,
                    wave: &mut next_wave,
                    next_id: &mut next_id,
                    collect_head_tag: false,
                };
                write_buffered(resolved_html, &mut sub_buf, &mut ctx);
            }
            if !sub_buf.is_empty() {
                sub_pieces.push(BufferedPiece::Static(sub_buf));
            }
            slot_arena[slot_idx] = sub_pieces;
        }

        wave = next_wave;
    }

    let head_buf = render_head_collector_buffered(head_collector);
    let static_len: usize = root_pieces
        .iter()
        .chain(slot_arena.iter().flat_map(|slot| slot.iter()))
        .map(|p| match p {
            BufferedPiece::Static(s) => s.len(),
            BufferedPiece::Slot(_) | BufferedPiece::HeadSlot => 0,
        })
        .sum();
    let mut out = String::with_capacity(static_len + head_buf.len());

    let mut head_injected = false;
    let mut first_static_offset = match head_insertion {
        HeadInsertion::OffsetInFirstStatic(offset) => Some(offset),
        HeadInsertion::None | HeadInsertion::Slot => None,
    };
    let mut stack: Vec<std::vec::IntoIter<BufferedPiece>> = Vec::new();
    stack.push(root_pieces.into_iter());

    while let Some(iter) = stack.last_mut() {
        match iter.next() {
            Some(BufferedPiece::Static(s)) => {
                if let Some(offset) = first_static_offset.take() {
                    out.push_str(&s[..offset]);
                    out.push_str(&head_buf);
                    out.push_str(&s[offset..]);
                    head_injected = true;
                } else {
                    out.push_str(&s);
                }
            }
            Some(BufferedPiece::HeadSlot) => {
                out.push_str(&head_buf);
                head_injected = true;
            }
            Some(BufferedPiece::Slot(slot_idx)) => {
                let slot_pieces = std::mem::take(&mut slot_arena[slot_idx]);
                stack.push(slot_pieces.into_iter());
            }
            None => {
                stack.pop();
            }
        }
    }

    if !head_injected && !head_buf.is_empty() {
        out = splice_head_markup(out, &head_buf, None);
    }
    Ok(out)
}
