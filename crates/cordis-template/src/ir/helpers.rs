use std::borrow::Cow;

use cordis_ssr::ClientDirective;

use crate::error::TemplateError;
use crate::parser::{AttrPart, ParsedAttr, RawTextPart, TemplateNode};
use crate::vm::{BytecodeChunk, Op};

use super::types::{AttrSanitizer, IrOp, PropArg};

pub(super) fn extract_static_attr(attrs: &[ParsedAttr], target: &str) -> Option<String> {
    for attr in attrs {
        if let ParsedAttr::Static { name, value, .. } = attr
            && name.eq_ignore_ascii_case(target)
        {
            return Some(value.clone());
        }
    }
    None
}

pub(super) fn strip_slot_projection(node: &TemplateNode) -> Option<(String, TemplateNode)> {
    let TemplateNode::Element {
        tag,
        attrs,
        children,
        self_closing,
        is_component,
        is_slot,
        span,
    } = node
    else {
        return None;
    };

    let mut slot_name = None;
    let mut kept_attrs = Vec::with_capacity(attrs.len());
    for attr in attrs {
        if let ParsedAttr::Static { name, value, .. } = attr
            && name.eq_ignore_ascii_case("slot")
        {
            slot_name = Some(value.clone());
            continue;
        }
        kept_attrs.push(attr.clone());
    }

    let name = slot_name?;
    Some((
        name,
        TemplateNode::Element {
            tag: tag.clone(),
            attrs: kept_attrs,
            children: children.clone(),
            self_closing: *self_closing,
            is_component: *is_component,
            is_slot: *is_slot,
            span: *span,
        },
    ))
}

/// Classifies URL-bearing HTML/SVG attributes in O(1) time using a length-switched
/// ASCII case-insensitive matcher (`href`, `src`, `action`, `formaction`, `poster`,
/// `cite`, `data`, `xlink:href`).
#[inline]
pub fn is_url_attr(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("src"),
        4 => {
            name.eq_ignore_ascii_case("href")
                || name.eq_ignore_ascii_case("cite")
                || name.eq_ignore_ascii_case("data")
        }
        6 => name.eq_ignore_ascii_case("action") || name.eq_ignore_ascii_case("poster"),
        10 => name.eq_ignore_ascii_case("formaction") || name.eq_ignore_ascii_case("xlink:href"),
        _ => false,
    }
}

/// Classifies inline HTML/SVG event handler attributes (`on*` in any ASCII case)
/// in O(1) time without regular expressions.
#[inline]
pub fn is_event_handler_attr(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() > 2 && bytes[0].eq_ignore_ascii_case(&b'o') && bytes[1].eq_ignore_ascii_case(&b'n')
}

/// Classifies the `iframe` `srcdoc` attribute (ASCII case-insensitive) in O(1) time.
#[inline]
pub fn is_srcdoc_attr(name: &str) -> bool {
    name.len() == 6 && name.eq_ignore_ascii_case("srcdoc")
}

/// Classifies the `srcset` attribute (ASCII case-insensitive) in O(1) time.
#[inline]
pub fn is_srcset_attr(name: &str) -> bool {
    name.len() == 6 && name.eq_ignore_ascii_case("srcset")
}

/// Classifies the runtime [`AttrSanitizer`] required for an HTML/SVG attribute name
/// in O(1) time.
#[inline]
pub fn attr_sanitizer(name: &str) -> AttrSanitizer {
    if is_url_attr(name) {
        AttrSanitizer::Url
    } else if is_srcset_attr(name) {
        AttrSanitizer::Srcset
    } else {
        AttrSanitizer::Plain
    }
}

pub(super) fn has_non_empty_raw_body(parts: &[RawTextPart]) -> bool {
    parts.iter().any(|part| match part {
        RawTextPart::Static(s) => !s.trim().is_empty(),
        RawTextPart::Expr { .. } => true,
    })
}

pub(super) fn build_interpolated_expr(parts: &[AttrPart]) -> String {
    let mut out = String::new();
    let starts_with_expr = matches!(parts.first(), Some(AttrPart::Expr { .. }));
    if starts_with_expr {
        out.push_str("\"\"");
    }
    for (i, part) in parts.iter().enumerate() {
        if i > 0 || starts_with_expr {
            out.push_str(" + ");
        }
        match part {
            AttrPart::Static(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            AttrPart::Expr { expr, .. } => {
                out.push('(');
                out.push_str(expr);
                out.push('\n');
                out.push(')');
            }
        }
    }
    out
}

pub(super) fn parse_client_directive(
    suffix: &str,
    attr: &ParsedAttr,
    tag: &str,
) -> Result<ClientDirective, TemplateError> {
    match suffix {
        "load" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Load),
            _ => Err(TemplateError::compile(
                format!("`client:load` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "idle" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Idle),
            _ => Err(TemplateError::compile(
                format!("`client:idle` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "visible" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Visible),
            _ => Err(TemplateError::compile(
                format!("`client:visible` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "media" => match attr {
            ParsedAttr::Static { value, .. } if !value.trim().is_empty() => {
                Ok(ClientDirective::Media(Cow::Owned(value.clone())))
            }
            ParsedAttr::Flag { .. } => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` requires a non-empty media query string"),
                attr.span(),
            )),
            ParsedAttr::Static { .. } => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` requires a non-empty media query string"),
                attr.span(),
            )),
            ParsedAttr::Expr { .. } | ParsedAttr::Interpolated { .. } => {
                Err(TemplateError::compile(
                    format!("`client:media` on `<{tag}>` must be a static media query string"),
                    attr.span(),
                ))
            }
        },
        "only" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Only(None)),
            ParsedAttr::Static { value, .. } => {
                let trimmed = value.trim();
                Ok(ClientDirective::Only(
                    (!trimmed.is_empty()).then(|| Cow::Owned(trimmed.to_owned())),
                ))
            }
            ParsedAttr::Expr { .. } | ParsedAttr::Interpolated { .. } => {
                Err(TemplateError::compile(
                    format!("`client:only` on `<{tag}>` must be a flag or static string hint"),
                    attr.span(),
                ))
            }
        },
        _ => Err(TemplateError::compile(
            format!("unknown client directive `client:{suffix}` on `<{tag}>`"),
            attr.span(),
        )),
    }
}

pub(super) fn has_is_global_attr(attrs: &[ParsedAttr]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.name().eq_ignore_ascii_case("is:global"))
}

pub(super) fn has_scoped_style(nodes: &[TemplateNode]) -> bool {
    let mut worklist: Vec<&[TemplateNode]> = vec![nodes];
    while let Some(slice) = worklist.pop() {
        for node in slice {
            match node {
                TemplateNode::RawTextElement {
                    is_style: true,
                    attrs,
                    ..
                } if !has_is_global_attr(attrs) => return true,
                TemplateNode::Element { children, .. } => {
                    if !children.is_empty() {
                        worklist.push(children);
                    }
                }
                TemplateNode::If {
                    branches,
                    else_branch,
                    ..
                } => {
                    for b in branches {
                        if !b.body.is_empty() {
                            worklist.push(&b.body);
                        }
                    }
                    if let Some(else_nodes) = else_branch.as_deref()
                        && !else_nodes.is_empty()
                    {
                        worklist.push(else_nodes);
                    }
                }
                TemplateNode::Each {
                    body, else_branch, ..
                } => {
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if let Some(else_nodes) = else_branch.as_deref()
                        && !else_nodes.is_empty()
                    {
                        worklist.push(else_nodes);
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[inline]
pub(super) fn is_unscoped_metadata_tag(tag: &str) -> bool {
    tag.eq_ignore_ascii_case("html")
        || tag.eq_ignore_ascii_case("head")
        || tag.eq_ignore_ascii_case("meta")
        || tag.eq_ignore_ascii_case("title")
        || tag.eq_ignore_ascii_case("link")
        || tag.eq_ignore_ascii_case("style")
        || tag.eq_ignore_ascii_case("script")
        || tag.eq_ignore_ascii_case("template")
}

pub(super) fn estimate_ir_size(ops: &[IrOp]) -> usize {
    let mut size = 0usize;
    let mut worklist: Vec<&[IrOp]> = vec![ops];
    while let Some(slice) = worklist.pop() {
        for op in slice {
            match op {
                IrOp::StaticHtml(s) => size = size.saturating_add(s.len()),
                IrOp::TextExpr { .. }
                | IrOp::AttrExpr { .. }
                | IrOp::StyleExpr(_)
                | IrOp::ScriptJsonExpr(_)
                | IrOp::RawExpr { .. } => size = size.saturating_add(32),
                IrOp::StyleBlock { ops, .. } => {
                    if !ops.is_empty() {
                        worklist.push(ops);
                    }
                }
                IrOp::ComponentCall { slots, client, .. } => {
                    size = size.saturating_add(if client.is_some() { 160 } else { 64 });
                    for slot_ops in slots.values() {
                        if !slot_ops.is_empty() {
                            worklist.push(slot_ops);
                        }
                    }
                }
                IrOp::SlotOutlet { fallback, .. } => {
                    size = size.saturating_add(32);
                    if !fallback.is_empty() {
                        worklist.push(fallback);
                    }
                }
                IrOp::Conditional { branches, else_ops } => {
                    if let Some(first) = branches.first()
                        && !first.ops.is_empty()
                    {
                        worklist.push(&first.ops);
                    } else if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                IrOp::Loop { body, else_ops, .. } => {
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
            }
        }
    }
    size
}

#[inline]
pub(super) fn chunk_reads_slot(chunk: &BytecodeChunk, target_slot: u16) -> bool {
    chunk.ops.iter().any(|op| match *op {
        Op::LoadLocal(slot) | Op::LoadLocalField { slot, .. } => slot == target_slot,
        _ => false,
    })
}

pub(super) fn template_uses_slot(
    frontmatter: Option<&BytecodeChunk>,
    ops: &[IrOp],
    target_slot: u16,
) -> bool {
    if frontmatter.is_some_and(|fm| chunk_reads_slot(fm, target_slot)) {
        return true;
    }
    let mut worklist: Vec<&[IrOp]> = vec![ops];
    while let Some(slice) = worklist.pop() {
        for op in slice {
            match op {
                IrOp::StaticHtml(_) => {}
                IrOp::TextExpr { expr, .. }
                | IrOp::AttrExpr { expr, .. }
                | IrOp::StyleExpr(expr)
                | IrOp::ScriptJsonExpr(expr)
                | IrOp::RawExpr { expr, .. } => {
                    if chunk_reads_slot(expr, target_slot) {
                        return true;
                    }
                }
                IrOp::StyleBlock { ops, .. } => {
                    if !ops.is_empty() {
                        worklist.push(ops);
                    }
                }
                IrOp::ComponentCall { props, slots, .. } => {
                    for binding in props {
                        if let PropArg::Expr(chunk) = &binding.arg
                            && chunk_reads_slot(chunk, target_slot)
                        {
                            return true;
                        }
                    }
                    for slot_ops in slots.values() {
                        if !slot_ops.is_empty() {
                            worklist.push(slot_ops);
                        }
                    }
                }
                IrOp::SlotOutlet { fallback, .. } => {
                    if !fallback.is_empty() {
                        worklist.push(fallback);
                    }
                }
                IrOp::Conditional { branches, else_ops } => {
                    for branch in branches {
                        if chunk_reads_slot(&branch.condition, target_slot) {
                            return true;
                        }
                        if !branch.ops.is_empty() {
                            worklist.push(&branch.ops);
                        }
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                IrOp::Loop {
                    iterable,
                    body,
                    else_ops,
                    ..
                } => {
                    if chunk_reads_slot(iterable, target_slot) {
                        return true;
                    }
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
            }
        }
    }
    false
}
