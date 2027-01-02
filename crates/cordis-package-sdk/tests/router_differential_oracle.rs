#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use cordis_package_sdk::wasi_http::{Method, Params, Request, Response, Router};

/// Deterministic zero-dependency SplitMix64 PRNG for seeded differential tests.
#[derive(Debug, Clone)]
struct SplitMix64 {
  state: u64,
}

impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self { state: seed }
  }

  fn next_u64(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn next_usize(&mut self, bound: usize) -> usize {
    assert!(bound > 0);
    (self.next_u64() as usize) % bound
  }

  fn next_bool(&mut self) -> bool {
    (self.next_u64() & 1) == 1
  }

  fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
    &items[self.next_usize(items.len())]
  }
}

fn parse_env_seed() -> Option<u64> {
  let raw = std::env::var("CORDIS_FUZZ_SEED").ok()?;
  let trimmed = raw.trim();
  if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
    Some(u64::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("invalid hex CORDIS_FUZZ_SEED={raw:?}: {e}")))
  } else {
    Some(trimmed.parse::<u64>().unwrap_or_else(|e| panic!("invalid decimal CORDIS_FUZZ_SEED={raw:?}: {e}")))
  }
}

fn case_seeds(count: usize, base: u64) -> Vec<u64> {
  if let Some(seed) = parse_env_seed() {
    return vec![seed];
  }
  let mut rng = SplitMix64::new(base);
  (0..count).map(|_| rng.next_u64()).collect()
}

// ---------------------------------------------------------------------------
// Independent linear reference model (no RouteNode, no MatchCache)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum RefSeg {
  Static(String),
  Param(String),
  Wildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RefStructSeg {
  Static(String),
  Param,
  Wildcard,
}

impl RefSeg {
  fn structural(&self) -> RefStructSeg {
    match self {
      Self::Static(s) => RefStructSeg::Static(s.clone()),
      Self::Param(_) => RefStructSeg::Param,
      Self::Wildcard(_) => RefStructSeg::Wildcard,
    }
  }
}

fn ref_hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn ref_canonical_segment(seg: &str) -> String {
  let mut out = String::with_capacity(seg.len());
  for ch in seg.chars() {
    match ch {
      '%' => out.push_str("%25"),
      '?' => out.push_str("%3F"),
      '#' => out.push_str("%23"),
      _ => out.push(ch),
    }
  }
  out
}

fn ref_percent_decode_param(input: &str) -> String {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%'
      && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (ref_hex_val(bytes[i + 1]), ref_hex_val(bytes[i + 2]))
    {
      out.push((hi << 4) | lo);
      i += 3;
      continue;
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

fn ref_decode_path_segment(raw: &str) -> Result<String, ()> {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      0 | b'\\' => return Err(()),
      b'%' => {
        if i + 2 >= bytes.len() {
          return Err(());
        }
        let (Some(hi), Some(lo)) = (ref_hex_val(bytes[i + 1]), ref_hex_val(bytes[i + 2])) else {
          return Err(());
        };
        let decoded = (hi << 4) | lo;
        match decoded {
          0 | b'/' | b'\\' => return Err(()),
          b'?' => out.extend_from_slice(b"%3F"),
          b'#' => out.extend_from_slice(b"%23"),
          b'%' => out.extend_from_slice(b"%25"),
          _ => out.push(decoded),
        }
        i += 3;
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8(out).map_err(|_| ())
}

fn ref_strip_query_and_fragment(raw_target: &str) -> &str {
  let without_frag = raw_target.split_once('#').map_or(raw_target, |(p, _)| p);
  without_frag.split_once('?').map_or(without_frag, |(p, _)| p)
}

fn ref_normalize_path(raw_target: &str) -> Result<Vec<String>, ()> {
  let raw_path = ref_strip_query_and_fragment(raw_target);
  let mut stack: Vec<String> = Vec::new();
  for raw_seg in raw_path.split('/').filter(|s| !s.is_empty()) {
    let decoded = ref_decode_path_segment(raw_seg)?;
    match decoded.as_str() {
      "." => {}
      ".." => {
        if stack.pop().is_none() {
          return Err(());
        }
      }
      _ => stack.push(decoded),
    }
  }
  Ok(stack)
}

fn parse_pattern_segs(pattern: &str) -> Vec<RefSeg> {
  pattern
    .split('/')
    .filter(|s| !s.is_empty())
    .map(|seg| {
      if let Some(wild) = seg.strip_prefix('*') {
        RefSeg::Wildcard(wild.to_owned())
      } else if let Some(param) = seg.strip_prefix(':') {
        RefSeg::Param(param.to_owned())
      } else {
        RefSeg::Static(ref_canonical_segment(seg))
      }
    })
    .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefPrefix {
  segs: Vec<RefStructSeg>,
}

impl RefPrefix {
  fn from_pattern(prefix: &str) -> Option<Self> {
    let segs: Vec<RefStructSeg> = parse_pattern_segs(prefix).into_iter().map(|s| s.structural()).collect();
    if segs.is_empty() { None } else { Some(Self { segs }) }
  }

  fn join(outer: Option<&Self>, inner: Option<Self>) -> Option<Self> {
    match (outer, inner) {
      (None, p) => p,
      (Some(o), None) => Some(o.clone()),
      (Some(o), Some(i)) => {
        let mut combined = o.segs.clone();
        combined.extend(i.segs);
        Some(Self { segs: combined })
      }
    }
  }

  fn specificity(&self) -> (usize, usize, usize) {
    let non_wild = self.segs.iter().filter(|s| !matches!(s, RefStructSeg::Wildcard)).count();
    let statics = self.segs.iter().filter(|s| matches!(s, RefStructSeg::Static(_))).count();
    (non_wild, statics, self.segs.len())
  }

  fn matches(&self, path_segs: &[String]) -> bool {
    fn match_rec(prefix: &[RefStructSeg], path: &[String]) -> bool {
      let Some((first, rest)) = prefix.split_first() else {
        return true;
      };
      match first {
        RefStructSeg::Static(expected) => path.first().is_some_and(|actual| actual == expected) && match_rec(rest, &path[1..]),
        RefStructSeg::Param => !path.is_empty() && match_rec(rest, &path[1..]),
        RefStructSeg::Wildcard => (0..=path.len()).any(|consume| match_rec(rest, &path[consume..])),
      }
    }
    match_rec(&self.segs, path_segs)
  }
}

#[derive(Debug, Clone)]
struct RefRoute {
  is_static: bool,
  segs: Vec<RefSeg>,
  structural: Vec<RefStructSeg>,
  method: Option<Method>,
  handler_id: usize,
}

#[derive(Debug, Clone)]
struct RefFallback {
  prefix: Option<RefPrefix>,
  fallback_id: usize,
}

#[derive(Debug, Clone, Default)]
struct RefRouter {
  routes: Vec<RefRoute>,
  fallbacks: Vec<RefFallback>,
}

/// Lexicographical step rank encoding exact `Router` dynamic trie precedence.
/// Smaller values indicate higher precedence (visited earlier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StepRank(u8, usize);

type ParamList = Vec<(String, String)>;
type DynamicMatch = (Vec<StepRank>, ParamList);
type BestDynamic = (Vec<StepRank>, u8, usize, ParamList);

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefOutcome {
  status: u16,
  handler_id: Option<String>,
  params: Vec<(String, String)>,
  allow: Option<String>,
  expect_empty_body: bool,
}

impl RefRouter {
  fn new() -> Self {
    Self::default()
  }

  fn insert_route(&mut self, method: Option<Method>, segs: Vec<RefSeg>, handler_id: usize) {
    let is_static = !segs.iter().any(|s| matches!(s, RefSeg::Param(_) | RefSeg::Wildcard(_)));
    let structural: Vec<RefStructSeg> = segs.iter().map(RefSeg::structural).collect();
    if let Some(existing) = self.routes.iter_mut().find(|r| r.is_static == is_static && r.structural == structural && r.method == method) {
      existing.segs = segs;
      existing.handler_id = handler_id;
    } else {
      self.routes.push(RefRoute { is_static, segs, structural, method, handler_id });
    }
  }

  fn route(&mut self, method: Option<Method>, pattern: &str, handler_id: usize) {
    self.insert_route(method, parse_pattern_segs(pattern), handler_id);
  }

  fn insert_fallback(&mut self, prefix: Option<RefPrefix>, fallback_id: usize) {
    if let Some(existing) = self.fallbacks.iter_mut().find(|fb| fb.prefix == prefix) {
      existing.fallback_id = fallback_id;
    } else {
      self.fallbacks.push(RefFallback { prefix, fallback_id });
    }
  }

  fn fallback(&mut self, fallback_id: usize) {
    self.insert_fallback(None, fallback_id);
  }

  fn nest(&mut self, prefix: &str, sub: RefRouter) {
    let prefix_segs = parse_pattern_segs(prefix);
    let prefix_scope = RefPrefix::from_pattern(prefix);

    for r in sub.routes {
      let mut combined = prefix_segs.clone();
      combined.extend(r.segs);
      self.insert_route(r.method, combined, r.handler_id);
    }

    for fb in sub.fallbacks {
      let scoped = RefPrefix::join(prefix_scope.as_ref(), fb.prefix);
      self.insert_fallback(scoped, fb.fallback_id);
    }
  }

  fn merge(&mut self, other: RefRouter) {
    self.nest("/", other);
  }

  fn handle(&self, method: &Method, raw_target: &str) -> RefOutcome {
    let is_head = *method == Method::Head;
    let Ok(path_segs) = ref_normalize_path(raw_target) else {
      return RefOutcome { status: 400, handler_id: None, params: Vec::new(), allow: None, expect_empty_body: is_head };
    };

    let mut allowed: BTreeSet<String> = BTreeSet::new();
    let mut static_matched_any = false;
    let mut best_static: Option<(u8, usize)> = None;

    // 1. Evaluate static routes first.
    for r in self.routes.iter().filter(|r| r.is_static) {
      if static_segs_match(&r.segs, &path_segs) {
        static_matched_any = true;
        if let Some(m_rank) = method_match_rank(r.method.as_ref(), method) {
          if best_static.is_none_or(|(best_r, _)| m_rank < best_r) {
            best_static = Some((m_rank, r.handler_id));
          }
        } else if let Some(m) = &r.method {
          record_allowed_method(m, &mut allowed);
        }
      }
    }

    if let Some((_, handler_id)) = best_static {
      return RefOutcome { status: 200, handler_id: Some(format!("route:{handler_id}")), params: Vec::new(), allow: None, expect_empty_body: is_head };
    }

    // 2. Evaluate all dynamic routes linearly without RouteNode or MatchCache.
    let mut dynamic_matched_any = false;
    let mut best_dynamic: Option<BestDynamic> = None;

    for r in self.routes.iter().filter(|r| !r.is_static) {
      let Some((trace, params)) = linear_match_dynamic(&r.segs, &path_segs) else {
        continue;
      };
      dynamic_matched_any = true;
      if let Some(m_rank) = method_match_rank(r.method.as_ref(), method) {
        let is_better = match &best_dynamic {
          None => true,
          Some((best_trace, best_m_rank, _, _)) => (&trace, m_rank) < (best_trace, *best_m_rank),
        };
        if is_better {
          best_dynamic = Some((trace, m_rank, r.handler_id, params));
        }
      } else if let Some(m) = &r.method {
        record_allowed_method(m, &mut allowed);
      }
    }

    if let Some((_, _, handler_id, params)) = best_dynamic {
      return RefOutcome { status: 200, handler_id: Some(format!("route:{handler_id}")), params, allow: None, expect_empty_body: is_head };
    }

    // 3. 405 Method Not Allowed if any static or dynamic route matched the path.
    if static_matched_any || dynamic_matched_any {
      let allow = allowed.into_iter().collect::<Vec<_>>().join(", ");
      return RefOutcome { status: 405, handler_id: None, params: Vec::new(), allow: Some(allow), expect_empty_body: is_head };
    }

    // 4. Scoped fallback with highest specificity (last wins on tie, matching max_by_key).
    if let Some(fb) = self.fallbacks.iter().filter(|fb| fb.prefix.as_ref().is_none_or(|p| p.matches(&path_segs))).max_by_key(|fb| fb.prefix.as_ref().map_or((0, 0, 0), RefPrefix::specificity)) {
      return RefOutcome { status: 404, handler_id: Some(format!("fallback:{}", fb.fallback_id)), params: Vec::new(), allow: None, expect_empty_body: is_head };
    }

    // 5. Default 404 Not Found.
    RefOutcome { status: 404, handler_id: None, params: Vec::new(), allow: None, expect_empty_body: is_head }
  }
}

fn static_segs_match(pattern: &[RefSeg], path: &[String]) -> bool {
  if pattern.len() != path.len() {
    return false;
  }
  pattern.iter().zip(path.iter()).all(|(p, actual)| matches!(p, RefSeg::Static(expected) if expected == actual))
}

fn method_match_rank(route_method: Option<&Method>, req_method: &Method) -> Option<u8> {
  match route_method {
    Some(m) if m == req_method => Some(0),
    Some(Method::Get) if *req_method == Method::Head => Some(1),
    None => Some(2),
    _ => None,
  }
}

fn record_allowed_method(method: &Method, allowed: &mut BTreeSet<String>) {
  allowed.insert(method.as_str().to_owned());
  if *method == Method::Get {
    allowed.insert(Method::Head.as_str().to_owned());
  }
}

/// Independent unmemoized backtracking matcher for a single dynamic route pattern.
/// Returns the highest-precedence (minimum lexicographical `Vec<StepRank>`) match and decoded params.
fn linear_match_dynamic(pattern: &[RefSeg], path: &[String]) -> Option<DynamicMatch> {
  fn search(pattern: &[RefSeg], p_idx: usize, path: &[String], offset: usize, trace: &mut Vec<StepRank>, params: &mut ParamList, best: &mut Option<DynamicMatch>) {
    let n = path.len();
    if p_idx == pattern.len() {
      if offset == n {
        trace.push(StepRank(0, 0));
        if best.as_ref().is_none_or(|(best_trace, _)| &*trace < best_trace) {
          *best = Some((trace.clone(), params.clone()));
        }
        trace.pop();
      }
      return;
    }

    if offset < n {
      match &pattern[p_idx] {
        RefSeg::Static(expected) => {
          if &path[offset] == expected {
            trace.push(StepRank(0, 0));
            search(pattern, p_idx + 1, path, offset + 1, trace, params, best);
            trace.pop();
          }
        }
        RefSeg::Param(name) => {
          trace.push(StepRank(1, 0));
          let pushed = !name.is_empty();
          if pushed {
            params.push((name.clone(), ref_percent_decode_param(&path[offset])));
          }
          search(pattern, p_idx + 1, path, offset + 1, trace, params, best);
          if pushed {
            params.pop();
          }
          trace.pop();
        }
        RefSeg::Wildcard(name) => {
          // Non-full splits k in (offset..n).rev() come before full consumption k == n.
          let has_more_pattern = p_idx + 1 < pattern.len();
          if has_more_pattern {
            for k in (offset..n).rev() {
              trace.push(StepRank(2, n - k));
              let pushed = !name.is_empty();
              if pushed {
                params.push((name.clone(), decode_wildcard_slice(&path[offset..k])));
              }
              search(pattern, p_idx + 1, path, k, trace, params, best);
              if pushed {
                params.pop();
              }
              trace.pop();
            }
          }
          // Full consumption k == n.
          trace.push(StepRank(3, 0));
          let pushed = !name.is_empty();
          if pushed {
            params.push((name.clone(), decode_wildcard_slice(&path[offset..n])));
          }
          search(pattern, p_idx + 1, path, n, trace, params, best);
          if pushed {
            params.pop();
          }
          trace.pop();
        }
      }
    } else if let RefSeg::Wildcard(name) = &pattern[p_idx] {
      // At offset == n, trailing wildcards consume empty slice with rank (1, 0) > EndOfPattern (0, 0).
      trace.push(StepRank(1, 0));
      let pushed = !name.is_empty();
      if pushed {
        params.push((name.clone(), String::new()));
      }
      search(pattern, p_idx + 1, path, n, trace, params, best);
      if pushed {
        params.pop();
      }
      trace.pop();
    }
  }

  let mut trace = Vec::with_capacity(pattern.len() + 1);
  let mut params = Vec::new();
  let mut best = None;
  search(pattern, 0, path, 0, &mut trace, &mut params, &mut best);
  best
}

fn decode_wildcard_slice(parts: &[String]) -> String {
  match parts {
    [] => String::new(),
    [only] => ref_percent_decode_param(only),
    many => {
      let joined = many.join("/");
      ref_percent_decode_param(&joined)
    }
  }
}

// ---------------------------------------------------------------------------
// Harness helpers
// ---------------------------------------------------------------------------

fn encode_params_header(params: &Params) -> String {
  let mut out = String::new();
  for (idx, (k, v)) in params.iter().enumerate() {
    if idx > 0 {
      out.push('\x1e');
    }
    out.push_str(k);
    out.push('\x1f');
    out.push_str(v);
  }
  out
}

fn encode_ref_params(params: &[(String, String)]) -> String {
  let mut out = String::new();
  for (idx, (k, v)) in params.iter().enumerate() {
    if idx > 0 {
      out.push('\x1e');
    }
    out.push_str(k);
    out.push('\x1f');
    out.push_str(v);
  }
  out
}

fn register_pair(router: &mut Router, oracle: &mut RefRouter, method: Option<Method>, pattern: &str, handler_id: usize) {
  oracle.route(method.clone(), pattern, handler_id);
  let id_header = format!("route:{handler_id}");
  let handler = move |_req: Request, params: Params| {
    let encoded_params = encode_params_header(&params);
    Response::text(format!("body:{id_header}")).header("x-handler-id", id_header.clone()).header("x-params", encoded_params)
  };
  match method {
    Some(m) => {
      router.route(m, pattern, handler);
    }
    None => {
      router.any(pattern, handler);
    }
  }
}

fn register_fallback_pair(router: &mut Router, oracle: &mut RefRouter, fallback_id: usize) {
  oracle.fallback(fallback_id);
  let id_header = format!("fallback:{fallback_id}");
  router.fallback(move |_req: Request| Response::not_found(format!("fb:{id_header}")).header("x-handler-id", id_header.clone()));
}

fn assert_parity(router: &Router, oracle: &RefRouter, method: &Method, raw_target: &str, ctx: &str) {
  let actual = router.handle(Request::new(method.clone(), raw_target));
  let expected = oracle.handle(method, raw_target);

  assert_eq!(actual.status, expected.status, "{ctx}: status mismatch for {method} {raw_target:?} (actual={actual:?}, expected={expected:?})");
  assert_eq!(actual.headers.get("x-handler-id").map(str::to_owned), expected.handler_id, "{ctx}: winning handler mismatch for {method} {raw_target:?}");

  if expected.status == 200 {
    let actual_params = actual.headers.get("x-params").unwrap_or("");
    let expected_params = encode_ref_params(&expected.params);
    assert_eq!(actual_params, expected_params, "{ctx}: params mismatch for {method} {raw_target:?}");
  }

  assert_eq!(actual.headers.get("allow").map(str::to_owned), expected.allow, "{ctx}: Allow header mismatch for {method} {raw_target:?}");

  if expected.expect_empty_body {
    assert!(actual.body.is_empty(), "{ctx}: HEAD response body must be empty for {method} {raw_target:?}, got {:?}", actual.body);
    assert!(actual.trailers.is_none(), "{ctx}: HEAD response trailers must be None for {method} {raw_target:?}");
  } else if expected.status == 200 {
    assert!(!actual.body.is_empty(), "{ctx}: non-HEAD 200 response body should be present for {method} {raw_target:?}");
  }
}

fn all_methods() -> Vec<Method> {
  vec![Method::Get, Method::Head, Method::Post, Method::Put, Method::Patch, Method::Delete, Method::Options, Method::Other(String::from("PURGE"))]
}

fn random_route_method(rng: &mut SplitMix64, allow_any: bool) -> Option<Method> {
  let methods = all_methods();
  if allow_any && rng.next_usize(10) == 0 {
    return None;
  }
  Some(rng.choose(&methods).clone())
}

const STATIC_TOKENS: &[&str] = &["api", "v1", "v2", "users", "me", "items", "files", "meta", "raw", "a", "b", "c", "x%25y", "q?mark", "h#ash"];
const PARAM_NAMES: &[&str] = &["id", "user_id", "slug", "item", "part", ""];
const WILD_NAMES: &[&str] = &["rest", "path", "tail", "mid", ""];
const REQUEST_TOKENS: &[&str] = &["api", "v1", "v2", "users", "me", "items", "files", "meta", "raw", "a", "b", "c", "42", "alice", "x%2525y", "q%3Fmark", "h%23ash", "hello%20world"];

fn gen_pattern(rng: &mut SplitMix64, max_depth: usize, max_wildcards: usize, allow_special_static: bool) -> String {
  let depth = rng.next_usize(max_depth + 1);
  if depth == 0 {
    return String::from("/");
  }
  let static_pool = if allow_special_static { STATIC_TOKENS } else { &STATIC_TOKENS[..12] };
  let mut wildcards = 0usize;
  let mut out = String::new();
  for _ in 0..depth {
    out.push('/');
    let roll = rng.next_usize(10);
    if roll < 5 {
      out.push_str(rng.choose(static_pool));
    } else if roll < 8 || wildcards >= max_wildcards {
      out.push(':');
      out.push_str(rng.choose(PARAM_NAMES));
    } else {
      wildcards += 1;
      out.push('*');
      out.push_str(rng.choose(WILD_NAMES));
    }
  }
  out
}

fn gen_request_target(rng: &mut SplitMix64, max_depth: usize, allow_query_or_messy: bool) -> String {
  let depth = rng.next_usize(max_depth + 1);
  let mut out = String::new();
  if depth == 0 {
    out.push('/');
  } else {
    for _ in 0..depth {
      out.push('/');
      if allow_query_or_messy && rng.next_usize(12) == 0 {
        out.push('/');
      }
      out.push_str(rng.choose(REQUEST_TOKENS));
    }
    if allow_query_or_messy && rng.next_usize(8) == 0 {
      out.push('/');
    }
  }
  if allow_query_or_messy {
    match rng.next_usize(8) {
      0 => out.push_str("?k=v&x=1%202"),
      1 => out.push_str("#frag"),
      2 => out.push_str("?a=b#sec"),
      _ => {}
    }
  }
  out
}

// ---------------------------------------------------------------------------
// Seeded differential oracle tests
// ---------------------------------------------------------------------------

#[test]
fn seeded_flat_router_differential_oracle() {
  let methods = all_methods();
  for seed in case_seeds(24, 0xC0D1_5001_0000_0001) {
    let mut rng = SplitMix64::new(seed);
    let mut router = Router::new();
    let mut oracle = RefRouter::new();
    let route_count = 14 + rng.next_usize(18);
    let mut patterns: Vec<String> = Vec::with_capacity(route_count);
    for next_id in 0..route_count {
      // Reuse existing patterns ~25% of the time to exercise multi-method nodes and overwrites.
      let pattern = if !patterns.is_empty() && rng.next_usize(4) == 0 { rng.choose(&patterns).clone() } else { gen_pattern(&mut rng, 5, 2, true) };
      let method = random_route_method(&mut rng, true);
      register_pair(&mut router, &mut oracle, method, &pattern, next_id);
      patterns.push(pattern);
    }

    if rng.next_bool() {
      register_fallback_pair(&mut router, &mut oracle, 0);
    }

    for probe in 0..180 {
      let method = rng.choose(&methods).clone();
      let target = if probe % 5 == 0 && !patterns.is_empty() {
        let pat = rng.choose(&patterns).clone();
        instantiate_pattern(&mut rng, &pat)
      } else {
        gen_request_target(&mut rng, 6, true)
      };
      let ctx = format!("flat seed=0x{seed:016x} probe={probe}");
      assert_parity(&router, &oracle, &method, &target, &ctx);
    }
  }
}

fn instantiate_pattern(rng: &mut SplitMix64, pattern: &str) -> String {
  let mut out = String::new();
  for seg in pattern.split('/').filter(|s| !s.is_empty()) {
    if seg.starts_with('*') {
      let count = rng.next_usize(4);
      for _ in 0..count {
        out.push('/');
        out.push_str(rng.choose(REQUEST_TOKENS));
      }
    } else if seg.starts_with(':') {
      out.push('/');
      out.push_str(rng.choose(REQUEST_TOKENS));
    } else {
      out.push('/');
      out.push_str(&ref_canonical_segment(seg));
    }
  }
  if out.is_empty() {
    out.push('/');
  }
  out
}

fn build_sub_router(rng: &mut SplitMix64, next_route_id: &mut usize, next_fb_id: &mut usize, depth: usize, recorded_patterns: &mut Vec<String>) -> (Router, RefRouter) {
  let mut router = Router::new();
  let mut oracle = RefRouter::new();

  let local_routes = 2 + rng.next_usize(5);
  for _ in 0..local_routes {
    let pattern = gen_pattern(rng, 3, 2, false);
    let method = random_route_method(rng, true);
    register_pair(&mut router, &mut oracle, method, &pattern, *next_route_id);
    *next_route_id += 1;
    recorded_patterns.push(pattern);
  }

  if rng.next_usize(3) != 0 {
    register_fallback_pair(&mut router, &mut oracle, *next_fb_id);
    *next_fb_id += 1;
  }

  if depth > 0 {
    let child_count = 1 + rng.next_usize(3);
    for _ in 0..child_count {
      let mut child_patterns = Vec::new();
      let (child_router, child_oracle) = build_sub_router(rng, next_route_id, next_fb_id, depth - 1, &mut child_patterns);
      if rng.next_usize(4) == 0 {
        router.merge(child_router);
        oracle.merge(child_oracle);
        recorded_patterns.extend(child_patterns);
      } else {
        let prefix = gen_prefix(rng);
        router.nest(&prefix, child_router);
        oracle.nest(&prefix, child_oracle);
        for cp in child_patterns {
          let joined = if prefix == "/" {
            cp
          } else if cp == "/" {
            prefix.clone()
          } else {
            format!("{prefix}{cp}")
          };
          recorded_patterns.push(joined);
        }
      }
    }
  }

  (router, oracle)
}

fn gen_prefix(rng: &mut SplitMix64) -> String {
  match rng.next_usize(6) {
    0 => String::from("/"),
    1 => format!("/{}", rng.choose(&STATIC_TOKENS[..8])),
    2 => format!("/{}/{}", rng.choose(&STATIC_TOKENS[..8]), rng.choose(&STATIC_TOKENS[..8])),
    3 => format!("/:{}", rng.choose(PARAM_NAMES)),
    4 => format!("/{}/:{}", rng.choose(&STATIC_TOKENS[..8]), rng.choose(PARAM_NAMES)),
    _ => format!("/*{}/{}", rng.choose(WILD_NAMES), rng.choose(&STATIC_TOKENS[..8])),
  }
}

#[test]
fn seeded_nested_and_merged_router_differential_oracle() {
  let methods = all_methods();
  for seed in case_seeds(20, 0xC0D1_5002_0000_0002) {
    let mut rng = SplitMix64::new(seed);
    let mut next_route_id = 0usize;
    let mut next_fb_id = 0usize;
    let mut recorded_patterns = Vec::new();

    let (router, oracle) = build_sub_router(&mut rng, &mut next_route_id, &mut next_fb_id, 2, &mut recorded_patterns);

    for probe in 0..180 {
      let method = rng.choose(&methods).clone();
      let target = if probe % 3 == 0 && !recorded_patterns.is_empty() {
        let pat = rng.choose(&recorded_patterns).clone();
        instantiate_pattern(&mut rng, &pat)
      } else {
        gen_request_target(&mut rng, 6, true)
      };
      let ctx = format!("nested seed=0x{seed:016x} probe={probe}");
      assert_parity(&router, &oracle, &method, &target, &ctx);
    }
  }
}

#[test]
fn seeded_path_normalization_and_encoding_differential_oracle() {
  let methods = all_methods();
  let raw_segments: &[&str] = &[
    "api", "users", "me", "files", "a", ".", "..", "%2e", "%2E", "%2e%2e", "%2E%2E", "hello%20world", "caf%C3%A9", "100%25", "pct%2520keep", "q%3Fmark", "h%23ash", "slash%2Fbad", "slash%2fbad",
    "back%5Cbad", "back%5cbad", "raw\\bad", "nul%00bad", "trunc%", "trunc%2", "bad%ZZhex", "utf8%FFbad",
  ];

  for seed in case_seeds(16, 0xC0D1_5003_0000_0003) {
    let mut rng = SplitMix64::new(seed);
    let mut router = Router::new();
    let mut oracle = RefRouter::new();

    // Seed routes covering canonical static segments, params, and wildcards.
    let fixed_routes = [
      (Some(Method::Get), "/"),
      (Some(Method::Get), "/api/users/me"),
      (Some(Method::Post), "/api/users/me"),
      (Some(Method::Get), "/api/q?mark/h#ash"),
      (Some(Method::Get), "/api/100%"),
      (Some(Method::Get), "/users/:id"),
      (Some(Method::Put), "/users/:id"),
      (Some(Method::Get), "/files/*path"),
      (Some(Method::Get), "/:a/:b"),
    ];
    for (next_id, (m, pat)) in fixed_routes.into_iter().enumerate() {
      register_pair(&mut router, &mut oracle, m, pat, next_id);
    }
    register_fallback_pair(&mut router, &mut oracle, 0);

    // Deterministic adversarial edge cases first.
    let edge_paths = [
      "/", "//", "/.", "/..", "/api/../users/me", "/api/../../users/me", "/users/%2e%2e/users/me", "/users/a%2Fb", "/users/a%2fb", "/users/a%5Cb", "/users/a\\b", "/users/a%00b", "/users/%",
      "/users/%2", "/users/%ZZ", "/users/%FF", "/users/hello%20world?q=1#f", "/users/100%25", "/users/pct%2520keep", "/users/q%3Fmark", "/users/h%23ash", "/files/a/./b/../c%20d/e%25f/",
      "/api/q%3Fmark/h%23ash", "/api/100%25",
    ];
    for (idx, path) in edge_paths.iter().enumerate() {
      let method = rng.choose(&methods).clone();
      let ctx = format!("norm-edge seed=0x{seed:016x} idx={idx}");
      assert_parity(&router, &oracle, &method, path, &ctx);
    }

    // Randomized normalization paths.
    for probe in 0..160 {
      let depth = 1 + rng.next_usize(5);
      let mut raw = String::new();
      for _ in 0..depth {
        raw.push('/');
        if rng.next_usize(8) == 0 {
          raw.push('/');
        }
        raw.push_str(rng.choose(raw_segments));
      }
      if rng.next_usize(5) == 0 {
        raw.push('/');
      }
      match rng.next_usize(6) {
        0 => raw.push_str("?foo=bar/baz&x=.."),
        1 => raw.push_str("#/../../bad%2F"),
        2 => raw.push_str("?a=%ZZ#b"),
        _ => {}
      }
      let method = rng.choose(&methods).clone();
      let ctx = format!("norm-rand seed=0x{seed:016x} probe={probe}");
      assert_parity(&router, &oracle, &method, &raw, &ctx);
    }
  }
}

#[test]
fn seeded_multi_wildcard_match_cache_stress_differential_oracle() {
  let methods = [Method::Get, Method::Head, Method::Post, Method::Put, Method::Delete];
  let tiny_alpha = ["a", "b", "c"];

  for seed in case_seeds(20, 0xC0D1_5004_0000_0004) {
    let mut rng = SplitMix64::new(seed);
    let mut router = Router::new();
    let mut oracle = RefRouter::new();
    let mut next_id = 0usize;

    // Build dense multi-wildcard tables over a small alphabet to maximize backtracking & MatchCache hits.
    let route_count = 10 + rng.next_usize(10);
    for _ in 0..route_count {
      let depth = 2 + rng.next_usize(4);
      let mut wild_count = 0usize;
      let mut pat = String::new();
      for pos in 0..depth {
        pat.push('/');
        let roll = rng.next_usize(10);
        if roll < 5 && wild_count < 3 {
          wild_count += 1;
          pat.push_str(&format!("*w{pos}"));
        } else if roll < 8 {
          pat.push_str(rng.choose(&tiny_alpha));
        } else {
          pat.push_str(&format!(":p{pos}"));
        }
      }
      let method = Some(rng.choose(&methods).clone());
      register_pair(&mut router, &mut oracle, method, &pat, next_id);
      next_id += 1;
    }

    // Add a static route to exercise static-to-multi-wildcard method backtracking.
    register_pair(&mut router, &mut oracle, Some(Method::Post), "/a/b/a", next_id);

    for probe in 0..160 {
      let depth = rng.next_usize(9);
      let mut path = String::new();
      if depth == 0 {
        path.push('/');
      } else {
        for _ in 0..depth {
          path.push('/');
          path.push_str(rng.choose(&tiny_alpha));
        }
      }
      let method = rng.choose(&methods).clone();
      let ctx = format!("multi-wild seed=0x{seed:016x} probe={probe}");
      assert_parity(&router, &oracle, &method, &path, &ctx);
    }
  }
}
