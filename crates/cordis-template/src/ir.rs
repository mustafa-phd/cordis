//! Minimal single-pass template scanner, IR structures, and content-addressed hashing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use cordis_core::codec::encode_postcard;
use cordis_integrity::{Blake3Hash, Blake3Hasher};
use cordis_ssr::{scan_close_tag, scan_html_attr, scan_tag_open};
use serde::{Deserialize, Serialize};

use crate::eval::{Expr, Frontmatter, TemplateImport, VmLimits, compile_expression, compile_frontmatter};
use crate::{SourceSpan, TemplateError, TemplateValue, from_postcard_bounded};

pub const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v2\0";

/// Splits optional `---` frontmatter from the template body, returning `(frontmatter, body, body_offset)`.
pub fn split_frontmatter(src: &str) -> Result<(Option<&str>, &str, usize), TemplateError> {
  let pos = if src.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
  let rest = &src[pos..];
  let mut lines = rest.split_inclusive('\n');
  let Some(first) = lines.next().filter(|l| l.trim() == "---") else {
    return Ok((None, rest, pos));
  };
  let (fm_start, mut cur) = (pos + first.len(), pos + first.len());
  for line in lines {
    if line.trim() == "---" {
      let body_offset = cur + line.len();
      return Ok((Some(&src[fm_start..cur]), &src[body_offset..], body_offset));
    }
    cur += line.len();
  }
  Err(TemplateError::parse("unclosed frontmatter delimiter `---`", SourceSpan::from_offset(src, pos)))
}

pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;

pub fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(TEMPLATE_HASH_DOMAIN).update_len_prefixed(source.as_bytes());
  if !props.is_empty()
    && let Ok(encoded) = encode_postcard(props)
  {
    h.update_len_prefixed(&encoded);
  }
  h.finalize()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
  Static(TemplateValue),
  Expr { expr: Expr, span: SourceSpan },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
  StaticHtml(String),
  TextExpr { expr: Expr, span: SourceSpan },
  RawExpr { expr: Expr, span: SourceSpan },
  Conditional { branches: Vec<(Expr, SourceSpan, Vec<IrOp>)>, else_ops: Vec<IrOp> },
  Loop { iterable: Expr, item: String, index: Option<String>, span: SourceSpan, body: Vec<IrOp>, else_ops: Vec<IrOp> },
  SlotOutlet { name: Option<String>, fallback: Vec<IrOp> },
  ComponentCall { name: String, props: Vec<(String, PropArg)>, slots: HashMap<String, Vec<IrOp>> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
  pub hash: Blake3Hash,
  pub frontmatter: Option<Frontmatter>,
  pub prop_schema: PropSchema,
  pub imports: Vec<TemplateImport>,
  pub ops: Vec<IrOp>,
  pub estimated_size: usize,
}
impl CompiledTemplate {
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    Ok(encode_postcard(self)?)
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    from_postcard_bounded(b)
  }
}

pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;

#[derive(Clone, Default)]
pub struct TemplateCompiler {
  pub limits: VmLimits,
}
impl TemplateCompiler {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
    self.compile_with_props(source, PropSchema::new())
  }
  pub fn compile_with_props(&self, source: &str, prop_schema: PropSchema) -> Result<CompiledTemplate, TemplateError> {
    let (hash, (fm_src, _, body_offset)) = (compute_template_hash(source, &prop_schema), split_frontmatter(source)?);
    let frontmatter = fm_src.filter(|fm| !fm.trim().is_empty()).map(|fm| compile_frontmatter(fm, &self.limits)).transpose()?;
    let imports = frontmatter.as_ref().map_or_else(Vec::new, |fm| fm.imports.clone());
    let mut sc = Scanner { src: source, i: body_offset, depth: 0, max_depth: self.limits.max_depth, limits: &self.limits };
    let ops = sc.scan_until(None, &[])?;
    let estimated_size = ops.iter().map(|o| if let IrOp::StaticHtml(s) = o { s.len() } else { 32 }).sum::<usize>().max(64);
    Ok(CompiledTemplate { hash, frontmatter, prop_schema, imports, ops, estimated_size })
  }
}

struct Scanner<'a> {
  src: &'a str,
  i: usize,
  depth: usize,
  max_depth: usize,
  limits: &'a VmLimits,
}
impl<'a> Scanner<'a> {
  fn sp(&self, off: usize) -> SourceSpan {
    SourceSpan::from_offset(self.src, off)
  }
  fn push_text(ops: &mut Vec<IrOp>, text: &str) {
    if !text.is_empty() {
      if let Some(IrOp::StaticHtml(prev)) = ops.last_mut() {
        prev.push_str(text);
      } else {
        ops.push(IrOp::StaticHtml(text.to_owned()));
      }
    }
  }
  fn dive<T>(&mut self, off: usize, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.depth >= self.max_depth {
      return Err(TemplateError::parse(format!("maximum template nesting depth ({}) exceeded", self.max_depth), self.sp(off)));
    }
    self.depth += 1;
    let r = f(self);
    self.depth -= 1;
    r
  }
  fn read_braced(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
    let open = self.i;
    let end = find_closing_brace(&self.src[open + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", self.sp(open)))?;
    self.i = open + 2 + end;
    Ok((&self.src[open + 1..open + 1 + end], self.sp(open + 1)))
  }
  fn scan_else(&mut self, close_kw: &str, open: usize) -> Result<Vec<IrOp>, TemplateError> {
    let ops = self.scan_until(None, &[close_kw])?;
    if self.i >= self.src.len() || self.read_braced()?.0.trim() != close_kw {
      return Err(TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)));
    }
    Ok(ops)
  }
  fn scan_until(&mut self, close_tag: Option<&str>, stop_kws: &[&str]) -> Result<Vec<IrOp>, TemplateError> {
    let (mut ops, mut lit) = (Vec::new(), String::new());
    while self.i < self.src.len() {
      let rest = &self.src[self.i..];
      if close_tag.is_some_and(|t| scan_close_tag(rest, t).is_some())
        || (!stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw(rest[1..].trim_start(), kw).is_some()))
      {
        break;
      }
      if rest.starts_with("{{") || rest.starts_with("}}") {
        lit.push(rest.as_bytes()[0] as char);
        self.i += 2;
      } else if rest.starts_with('}') {
        return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i)));
      } else if rest.starts_with('{') {
        Self::push_text(&mut ops, &std::mem::take(&mut lit));
        let open = self.i;
        let (raw, sp) = self.read_braced()?;
        let t = raw.trim();
        let op = if let Some(e) = strip_kw(t, "@html") {
          IrOp::RawExpr { expr: compile_expression(e, sp, self.limits)?, span: sp }
        } else if let Some(c) = strip_kw(t, "#if") {
          self.dive(open, |s| s.scan_if(c, sp, open))?
        } else if let Some(e) = strip_kw(t, "#each") {
          self.dive(open, |s| s.scan_each(e, sp, open))?
        } else if matches!(t, ":else" | "/if" | "/each") || t.starts_with(":else ") {
          return Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), sp));
        } else {
          IrOp::TextExpr { expr: compile_expression(t, sp, self.limits)?, span: sp }
        };
        ops.push(op);
      } else if let Some(op) = self.try_scan_tag()? {
        Self::push_text(&mut ops, &std::mem::take(&mut lit));
        ops.push(op);
      } else {
        let ch = rest.chars().next().unwrap();
        lit.push(ch);
        self.i += ch.len_utf8();
      }
    }
    Self::push_text(&mut ops, &lit);
    Ok(ops)
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(compile_expression(cond_src, sp, self.limits)?, sp, self.scan_until(None, &[":else if", ":else", "/if"])?)];
    while self.i < self.src.len() {
      let (tag, tsp) = self.read_braced()?;
      match tag.trim() {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else("/if", open)? }),
        t if strip_kw(t, ":else if").is_some() => {
          let nc = strip_kw(t, ":else if").unwrap();
          branches.push((compile_expression(nc, tsp, self.limits)?, tsp, self.scan_until(None, &[":else if", ":else", "/if"])?));
        }
        t => return Err(TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp)),
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &str, sp: SourceSpan, open: usize) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = header.rsplit_once(" as ").ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let (item, index) = binding.split_once(',').map_or_else(|| (binding.trim().to_owned(), None), |(a, b)| (a.trim().to_owned(), Some(b.trim().to_owned())));
    if item.is_empty() {
      return Err(TemplateError::parse("missing loop item variable name", sp));
    }
    let iterable = compile_expression(iter_src.trim(), sp, self.limits)?;
    let body = self.scan_until(None, &[":else", "/each"])?;
    if self.i >= self.src.len() {
      return Err(TemplateError::parse("unclosed `{#each}` block", self.sp(open)));
    }
    let (tag, tsp) = self.read_braced()?;
    let else_ops = match tag.trim() {
      "/each" => Vec::new(),
      ":else" => self.scan_else("/each", open)?,
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok(IrOp::Loop { iterable, item, index, span: sp, body, else_ops })
  }
  fn try_scan_tag(&mut self) -> Result<Option<IrOp>, TemplateError> {
    let rest = &self.src[self.i..];
    if !rest.starts_with('<') {
      return Ok(None);
    }
    let (is_slot, nlen) = if rest.starts_with("<slot") {
      (true, 4)
    } else if rest.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase) {
      (false, rest[1..].bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count())
    } else {
      return Ok(None);
    };
    if !rest.as_bytes().get(1 + nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/')) {
      return Ok(None);
    }
    let (open, name) = (self.i, &rest[1..1 + nlen]);
    let (mut s, after, self_closing) = scan_tag_open(&rest[1 + nlen..]).ok_or_else(|| TemplateError::parse(format!("unclosed `<{name}>`"), self.sp(open)))?;
    self.i = self.src.len() - after.len();
    let children = if self_closing {
      Vec::new()
    } else {
      let ops = self.dive(open, |sc| sc.scan_until(Some(name), &[]))?;
      self.i += scan_close_tag(&self.src[self.i..], name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
      ops
    };
    if is_slot {
      let mut slot_name = None;
      while let Some((k, v, next)) = scan_html_attr(s) {
        if k == "name" {
          slot_name = v.map(str::to_owned);
        }
        s = next;
      }
      return Ok(Some(IrOp::SlotOutlet { name: slot_name, fallback: children }));
    }
    let (base, mut props) = (self.sp(open + 1 + nlen), Vec::new());
    while let Some((k, v, next)) = scan_html_attr(s) {
      let value = match v {
        None => PropArg::Static(TemplateValue::Bool(true)),
        Some(raw) if raw.starts_with('{') && raw.ends_with('}') => PropArg::Expr { expr: compile_expression(raw[1..raw.len() - 1].trim(), base, self.limits)?, span: base },
        Some(raw) => PropArg::Static(TemplateValue::String(raw.to_owned())),
      };
      props.push((k.to_owned(), value));
      s = next;
    }
    let slots = if children.is_empty() { HashMap::new() } else { HashMap::from([(DEFAULT_SLOT.to_owned(), children)]) };
    Ok(Some(IrOp::ComponentCall { name: name.to_owned(), props, slots }))
  }
}

fn strip_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
  s.strip_prefix(kw).filter(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_whitespace() || c == '}')).map(str::trim)
}
fn find_closing_brace(text: &str) -> Option<usize> {
  let (mut depth, mut quote, mut esc) = (0usize, None::<char>, false);
  for (idx, ch) in text.char_indices() {
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if ch == '\\' => esc = true,
      Some(q) if ch == q => quote = None,
      Some(_) => {}
      None => match ch {
        '"' | '\'' => quote = Some(ch),
        '{' => depth += 1,
        '}' if depth == 0 => return Some(idx),
        '}' => depth -= 1,
        _ => {}
      },
    }
  }
  None
}
