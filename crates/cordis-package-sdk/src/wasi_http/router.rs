use super::{IntoResponse, Method, Request, Response};
use alloc::{
  boxed::Box,
  collections::{BTreeMap, BTreeSet},
  string::String,
  vec::Vec,
};

type BoxedHandler = Box<dyn Fn(Request, Params) -> Response>;

/// Named path parameters captured by [`Router`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
  entries: Vec<(String, String)>,
}

impl Params {
  /// Returns the captured value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  /// Iterates over captured `(name, value)` pairs.
  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
}

#[derive(Default)]
struct RouteNode {
  static_children: BTreeMap<String, RouteNode>,
  param_child: Option<(String, Box<RouteNode>)>,
  wildcard_child: Option<(String, Box<RouteNode>)>,
  handlers: Vec<(Option<Method>, BoxedHandler)>,
}

/// Zero-dependency, `#![no_std]` + `alloc` segment radix-tree HTTP router.
#[derive(Default)]
pub struct Router {
  root: RouteNode,
}

pub(super) fn percent_decode(input: &str, plus_as_space: bool) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'+' if plus_as_space => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < bytes.len() => {
        if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn path_segments(path: &str) -> Vec<&str> {
  path.split('/').filter(|s| !s.is_empty()).collect()
}

fn insert_handler(node: &mut RouteNode, method: Option<Method>, handler: BoxedHandler) {
  if let Some((_, existing)) = node.handlers.iter_mut().find(|(m, _)| *m == method) {
    *existing = handler;
  } else {
    node.handlers.push((method, handler));
  }
}

fn match_node<'a>(node: &'a RouteNode, segs: &[&str], captures: &mut Vec<(String, String)>) -> Option<&'a RouteNode> {
  if let Some((&head, rest)) = segs.split_first() {
    if let Some(child) = node.static_children.get(head)
      && let Some(found) = match_node(child, rest, captures)
    {
      return Some(found);
    }
    if let Some((name, child)) = &node.param_child {
      let checkpoint = captures.len();
      captures.push((name.clone(), percent_decode(head, false)));
      if let Some(found) = match_node(child, rest, captures) {
        return Some(found);
      }
      captures.truncate(checkpoint);
    }
    if let Some((name, child)) = &node.wildcard_child
      && !child.handlers.is_empty()
    {
      let joined = segs.join("/");
      if !name.is_empty() {
        captures.push((name.clone(), percent_decode(&joined, false)));
      }
      return Some(child);
    }
    None
  } else {
    if !node.handlers.is_empty() {
      return Some(node);
    }
    if let Some((name, child)) = &node.wildcard_child
      && !child.handlers.is_empty()
    {
      if !name.is_empty() {
        captures.push((name.clone(), String::new()));
      }
      return Some(child);
    }
    None
  }
}

fn allow_header_value(handlers: &[(Option<Method>, BoxedHandler)]) -> String {
  let mut methods = BTreeSet::new();
  for (m, _) in handlers {
    if let Some(method) = m {
      methods.insert(method.as_str());
      if *method == Method::Get {
        methods.insert(Method::Head.as_str());
      }
    }
  }
  let mut out = String::new();
  for (idx, m) in methods.into_iter().enumerate() {
    if idx > 0 {
      out.push_str(", ");
    }
    out.push_str(m);
  }
  out
}

impl Router {
  pub fn new() -> Self {
    Self::default()
  }

  fn register<F, R>(&mut self, method: Option<Method>, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    let mut node = &mut self.root;
    for seg in path_segments(pattern) {
      if let Some(wild) = seg.strip_prefix('*') {
        let (_, child) = node.wildcard_child.get_or_insert_with(|| (String::from(wild), Box::new(RouteNode::default())));
        node = child;
        break;
      } else if let Some(param) = seg.strip_prefix(':') {
        let (_, child) = node.param_child.get_or_insert_with(|| (String::from(param), Box::new(RouteNode::default())));
        node = child;
      } else {
        node = node.static_children.entry(String::from(seg)).or_default();
      }
    }
    insert_handler(node, method, Box::new(move |req, params| handler(req, params).into_response()));
    self
  }

  /// Registers a handler for a specific HTTP [`Method`] and path pattern.
  pub fn route<F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(Some(method), pattern, handler)
  }

  /// Registers a fallback handler matching any HTTP method for `pattern`.
  pub fn any<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(None, pattern, handler)
  }

  /// Dispatches an incoming [`Request`], returning automatic `404` or `405` (`Allow`) responses.
  pub fn handle(&self, req: Request) -> Response {
    let segs = path_segments(req.path());
    let mut captures = Vec::new();
    let Some(node) = match_node(&self.root, &segs, &mut captures) else {
      return Response::not_found("Not Found");
    };
    let params = Params { entries: captures };
    if let Some((_, handler)) = node.handlers.iter().find(|(m, _)| m.as_ref() == Some(&req.method)) {
      return handler(req, params);
    }
    if req.method == Method::Head
      && let Some((_, handler)) = node.handlers.iter().find(|(m, _)| *m == Some(Method::Get))
    {
      let mut resp = handler(req, params);
      resp.body.clear();
      resp.trailers = None;
      return resp;
    }
    if let Some((_, handler)) = node.handlers.iter().find(|(m, _)| m.is_none()) {
      return handler(req, params);
    }
    let allow = allow_header_value(&node.handlers);
    Response::method_not_allowed("Method Not Allowed").header("allow", allow)
  }
}

macro_rules! impl_router_methods {
  ($($fn:ident => $variant:ident),+ $(,)?) => {
    impl Router {
      $(
        pub fn $fn<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
        where
          F: Fn(Request, Params) -> R + 'static,
          R: IntoResponse,
        {
          self.route(Method::$variant, pattern, handler)
        }
      )+
    }
  };
}

impl_router_methods!(get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);
