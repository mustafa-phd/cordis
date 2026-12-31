use super::expr::trim_with_lead;
use super::{Scanner, SlotTarget, attrs::map_attr_scan_err, tag_delim};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{DEFAULT_SLOT, EscapeContext, IrOp, PropArg},
};
use cordis_ssr::{
  __internal::{HtmlAttrVal, TagOpenError, find_closing_brace, scan_close_tag, scan_close_tag_exact, scan_html_attr_with, scan_tag_open_with},
  TemplateValue,
};
use std::collections::BTreeMap;

impl Scanner<'_, '_> {
  pub(super) fn try_scan_tag(&mut self, extract_slot_prop: bool, known_nlen: Option<usize>) -> Result<Option<(IrOp, Option<String>)>, TemplateError> {
    let rest = self.rest();
    let (is_slot, nlen) = if rest.starts_with("<slot") {
      (true, 4)
    } else if rest.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase) {
      (false, known_nlen.unwrap_or_else(|| rest[1..].bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count()))
    } else {
      return Ok(None);
    };
    if !tag_delim(rest.as_bytes().get(1 + nlen)) {
      return Ok(None);
    }
    let (open, name, header_base) = (self.i, &rest[1..1 + nlen], self.i + 1 + nlen);
    let (header, after, self_closing) = scan_tag_open_with(&rest[1 + nlen..], Some(find_closing_brace)).map_err(|e| match e {
      TagOpenError::UnclosedQuote(off) => TemplateError::parse(format!("unclosed quote in `<{name}>`"), self.sp(header_base + off)),
      TagOpenError::UnbalancedBrace(off) => TemplateError::parse("unbalanced `{` brace in component tag", self.sp(header_base + off)),
      TagOpenError::UnclosedTag => TemplateError::parse(format!("unclosed `<{name}>`"), self.sp(open)),
    })?;
    self.i = self.end - after.len();
    let (mut slot_name, mut routed_slot, mut props, mut cur) = (None, None, Vec::new(), 0usize);
    while let Some((k, v, next)) = scan_component_attr(header, cur, header_base, |off| self.sp(off))? {
      cur = next;
      if extract_slot_prop
        && k == "slot"
        && let ComponentAttrVal::Str(s) = v
        && !s.is_empty()
      {
        routed_slot = Some(s.to_owned());
      } else if is_slot && k == "name" {
        slot_name = Some(match v {
          ComponentAttrVal::Str(s) => s.to_owned(),
          ComponentAttrVal::Expr { offset, .. } => return Err(TemplateError::parse("dynamic `<slot name={...}>` expression is not supported; slot names must be static strings", self.sp(offset))),
          ComponentAttrVal::Bool => return Err(TemplateError::parse("`<slot name>` requires a static string value", self.sp(open))),
        });
      } else if !is_slot {
        let arg = match v {
          ComponentAttrVal::Bool => PropArg::Static(TemplateValue::Bool(true)),
          ComponentAttrVal::Str(s) => PropArg::Static(TemplateValue::String(s.to_owned())),
          ComponentAttrVal::Expr { src: expr_src, offset } => {
            let (trimmed, lead) = trim_with_lead(expr_src);
            let esp = self.sp(offset + lead);
            PropArg::Expr { expr: self.compile_lower(trimmed, esp)?, span: esp }
          }
        };
        props.push((k.to_owned(), arg));
      }
    }
    let (mut fallback, mut slots) = (Vec::new(), BTreeMap::new());
    if !self_closing {
      let body = self.with_foreign_scope(false, |sc| sc.dive(open, |sc| sc.scan_body(Some(name), &[], EscapeContext::Text, if is_slot { SlotTarget::None } else { SlotTarget::Route(&mut slots) })))?;
      if is_slot {
        fallback = body;
      } else if !body.is_empty() && !(!slots.is_empty() && body.iter().all(|op| matches!(op, IrOp::StaticHtml(s) if s.trim().is_empty()))) {
        slots.insert(DEFAULT_SLOT.to_owned(), body);
      }
      let clen = if is_slot { scan_close_tag(self.rest(), name) } else { scan_close_tag_exact(self.rest(), name) };
      self.i += clen.ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
    }
    let op = if is_slot { IrOp::SlotOutlet { name: slot_name, fallback } } else { IrOp::ComponentCall { name: name.to_owned(), props, slots } };
    Ok(Some((op, routed_slot)))
  }
}

enum ComponentAttrVal<'a> {
  Bool,
  Str(&'a str),
  Expr { src: &'a str, offset: usize },
}

fn scan_component_attr<'a>(header: &'a str, mut p: usize, base_off: usize, sp: impl Fn(usize) -> SourceSpan) -> Result<Option<(&'a str, ComponentAttrVal<'a>, usize)>, TemplateError> {
  let bytes = header.as_bytes();
  p += bytes[p..].iter().take_while(|b| b.is_ascii_whitespace() || **b == b'/').count();
  if p >= bytes.len() {
    return Ok(None);
  }
  let Some(attr) = scan_html_attr_with(header, p, bytes.len(), |slice, is_quoted| if is_quoted { Ok(Some(1)) } else { find_closing_brace(&slice[1..]).map(|rel| Some(2 + rel)).ok_or(()) })
    .map_err(|e| map_attr_scan_err(e, base_off, &sp, true))?
  else {
    return Err(TemplateError::parse(
      match bytes[p] {
        b'{' => "shorthand `{...}` attribute is not supported in component tags; use `name={expr}`",
        b'}' => "unbalanced `}` brace in component attribute position",
        b'=' => "unexpected `=` in component attribute position",
        b'"' | b'\'' => "unexpected quote in component attribute position",
        _ => "unexpected token in component attribute position",
      },
      sp(base_off + p),
    ));
  };
  let val = match attr.val {
    None => ComponentAttrVal::Bool,
    Some(HtmlAttrVal { raw_start: val_start, quote: None, content_start: rs, content_end: re }) if bytes[val_start] == b'{' => {
      if re > rs + 1 && bytes[re - 1] == b'}' && find_closing_brace(&header[rs + 1..re]) == Some(re - rs - 2) {
        ComponentAttrVal::Expr { src: &header[rs + 1..re - 1], offset: base_off + rs + 1 }
      } else {
        return Err(TemplateError::parse("unquoted `{expr}` component attribute cannot contain trailing characters; quote the value or use a single `{expr}`", sp(base_off + val_start)));
      }
    }
    Some(HtmlAttrVal { content_start: rs, content_end: re, .. }) => ComponentAttrVal::Str(&header[rs..re]),
  };
  Ok(Some((attr.name, val, attr.next)))
}
