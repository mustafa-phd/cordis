use std::sync::{Arc, Mutex};

use cordis_core::{CoreError, Disposable, EventKey, EventOptions, RootHandle, SyncMode, WildcardEvent};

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

macro_rules! define_events {
  ($($ty:ident => $name:literal),+ $(,)?) => {
    $(
      struct $ty;
      impl EventKey for $ty {
        const NAME: &'static str = $name;
        type Payload = usize;
        type Output = ();
        type Mode = SyncMode;
      }
    )+

    struct EventEntry {
      name: &'static str,
      emit: fn(&RootHandle, usize),
    }

    const EVENT_POOL: &[EventEntry] = &[
      $(
        EventEntry {
          name: $name,
          emit: |root, payload| root.emit::<$ty>(&payload).expect("emit"),
        },
      )+
    ];
  };
}

define_events!(
  EvSingleA => "alpha",
  EvSingleB => "beta",
  EvDot2A => "alpha.beta",
  EvDot2B => "alpha.gamma",
  EvDot2C => "beta.alpha",
  EvDot3A => "alpha.beta.gamma",
  EvDot3B => "alpha.beta.delta",
  EvDot3C => "gamma.beta.alpha",
  EvDot4A => "alpha.beta.gamma.delta",
  EvDot4B => "alpha.alpha.beta.gamma",
  EvSlash2A => "alpha/beta",
  EvSlash2B => "beta/gamma",
  EvSlash3A => "alpha/beta/gamma",
  EvSlash3B => "alpha/delta/gamma",
  EvSlash4A => "alpha/beta/gamma/delta",
  EvColon2A => "alpha:beta",
  EvColon2B => "gamma:delta",
  EvColon3A => "alpha:beta:gamma",
  EvColon3B => "beta:alpha:delta",
  EvColon4A => "alpha:beta:gamma:delta",
  EvMixedDotSlash => "alpha.beta/gamma",
  EvMixedColonDot => "alpha:beta.gamma",
);

const LIT_SEGS: &[&str] = &["alpha", "beta", "gamma", "delta"];
const DELIMS: &[char] = &['.', '/', ':'];
const PRIORITIES: &[i32] = &[-10, -2, 0, 0, 1, 5, 10];

#[derive(Debug, Clone)]
enum OracleSeg {
  Lit(String),
  Single,
  Multi,
}

#[derive(Debug, Clone)]
enum OraclePattern {
  CatchAll,
  SingleAny,
  Delimited { delim: char, segments: Vec<OracleSeg>, canonical: String },
}

impl OraclePattern {
  fn parse(pattern: &str) -> Self {
    if pattern == "**" {
      return Self::CatchAll;
    }
    if pattern == "*" {
      return Self::SingleAny;
    }
    let delim = pattern.chars().find(|c| matches!(c, '.' | '/' | ':')).expect("pattern must contain a delimiter");
    let mut segments = Vec::new();
    let mut collapsed = false;
    for raw in pattern.split(delim) {
      match raw {
        "*" => segments.push(OracleSeg::Single),
        "**" => {
          if matches!(segments.last(), Some(OracleSeg::Multi)) {
            collapsed = true;
          } else {
            segments.push(OracleSeg::Multi);
          }
        }
        lit => segments.push(OracleSeg::Lit(lit.to_owned())),
      }
    }
    let canonical = if !collapsed {
      pattern.to_owned()
    } else if matches!(segments.as_slice(), [OracleSeg::Multi]) {
      format!("**{delim}**")
    } else {
      segments
        .iter()
        .map(|s| match s {
          OracleSeg::Lit(l) => l.as_str(),
          OracleSeg::Single => "*",
          OracleSeg::Multi => "**",
        })
        .collect::<Vec<_>>()
        .join(&delim.to_string())
    };
    Self::Delimited { delim, segments, canonical }
  }

  fn depth(&self) -> usize {
    match self {
      Self::CatchAll => 0,
      Self::SingleAny => 1,
      Self::Delimited { segments, .. } => segments.len(),
    }
  }

  fn canonical(&self) -> &str {
    match self {
      Self::CatchAll => "**",
      Self::SingleAny => "*",
      Self::Delimited { canonical, .. } => canonical,
    }
  }

  /// Naive recursive/DP linear-scan glob matcher.
  fn matches(&self, event: &str) -> bool {
    match self {
      Self::CatchAll => true,
      Self::SingleAny => !event.is_empty() && !event.bytes().any(|b| matches!(b, b'.' | b'/' | b':')),
      Self::Delimited { delim, segments, .. } => {
        if event.is_empty() {
          return false;
        }
        if !event.contains(*delim) && event.bytes().any(|b| matches!(b, b'.' | b'/' | b':')) {
          return false;
        }
        let parts: Vec<&str> = event.split(*delim).collect();
        if parts.iter().any(|p| p.is_empty()) {
          return false;
        }
        naive_match_segments(segments, &parts)
      }
    }
  }
}

fn naive_match_segments(pat: &[OracleSeg], parts: &[&str]) -> bool {
  match (pat.first(), parts.first()) {
    (None, None) => true,
    (Some(OracleSeg::Multi), _) => naive_match_segments(&pat[1..], parts) || (!parts.is_empty() && naive_match_segments(pat, &parts[1..])),
    (None, Some(_)) | (Some(_), None) => false,
    (Some(OracleSeg::Single), Some(_)) => naive_match_segments(&pat[1..], &parts[1..]),
    (Some(OracleSeg::Lit(lit)), Some(part)) => lit == part && naive_match_segments(&pat[1..], &parts[1..]),
  }
}

#[derive(Debug, Clone)]
struct OracleSub {
  id: usize,
  raw_pattern: String,
  parsed: OraclePattern,
  priority: i32,
  order: i64,
}

#[derive(Debug)]
struct ActiveSub {
  oracle: OracleSub,
  disp: Disposable,
}

fn gen_pattern(rng: &mut SplitMix64) -> String {
  match rng.next_usize(12) {
    0 => "**".to_owned(),
    1 => "*".to_owned(),
    _ => {
      let delim = *rng.choose(DELIMS);
      let seg_count = 2 + rng.next_usize(4); // 2..=5 segments
      let mut segs = Vec::with_capacity(seg_count);
      let mut has_wild = false;
      for _ in 0..seg_count {
        match rng.next_usize(6) {
          0 => {
            segs.push("*");
            has_wild = true;
          }
          1 => {
            segs.push("**");
            has_wild = true;
          }
          _ => segs.push(*rng.choose(LIT_SEGS)),
        }
      }
      if !has_wild {
        let idx = rng.next_usize(seg_count);
        segs[idx] = if rng.next_bool() { "*" } else { "**" };
      }
      segs.join(&delim.to_string())
    }
  }
}

fn oracle_expected_order(subs: &[ActiveSub], event_name: &str) -> Vec<usize> {
  // Match EventBus::matching_entries ordering:
  // 1. Filter matching subscriptions via linear scan.
  // 2. Group/sort by (depth, canonical_pattern) ascending, preserving per-bucket
  //    (priority, registration/prepend order).
  // 3. Stably sort all matched listeners by priority ascending.
  let mut matched: Vec<&OracleSub> = subs.iter().map(|s| &s.oracle).filter(|s| s.parsed.matches(event_name)).collect();
  matched
    .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.parsed.depth().cmp(&b.parsed.depth())).then_with(|| a.parsed.canonical().cmp(b.parsed.canonical())).then_with(|| a.order.cmp(&b.order)));
  matched.into_iter().map(|s| s.id).collect()
}

fn run_seeded_wildcard_case(seed: u64, steps: usize) {
  let mut rng = SplitMix64::new(seed);
  let root = RootHandle::new();
  let log: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
  let mut active: Vec<ActiveSub> = Vec::new();
  let mut next_id = 0usize;
  let mut append_seq = 1i64;
  let mut prepend_seq = -1i64;

  // Seed a few initial subscriptions before the main loop.
  for step in 0..steps {
    let action = if active.is_empty() {
      0
    } else if active.len() >= 14 {
      1 + rng.next_usize(2) // emit or unsubscribe
    } else {
      rng.next_usize(4) // 0=sub, 1=unsub, 2..=3=emit
    };

    match action {
      0 => {
        let pattern = gen_pattern(&mut rng);
        let priority = *rng.choose(PRIORITIES);
        let prepend = rng.next_usize(4) == 0;
        let id = next_id;
        next_id += 1;
        let order = if prepend {
          let o = prepend_seq;
          prepend_seq -= 1;
          o
        } else {
          let o = append_seq;
          append_seq += 1;
          o
        };
        let log_ref = Arc::clone(&log);
        let opts = EventOptions::priority(priority).with_prepend(prepend);
        let disp = root
          .on_pattern(
            &pattern,
            move |_ev: &WildcardEvent<'_>| -> Result<(), CoreError> {
              log_ref.lock().unwrap().push(id);
              Ok(())
            },
            opts,
          )
          .unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} failed to register pattern={pattern:?}: {e}"));
        let parsed = OraclePattern::parse(&pattern);
        active.push(ActiveSub { oracle: OracleSub { id, raw_pattern: pattern, parsed, priority, order }, disp });
      }
      1 => {
        let idx = rng.next_usize(active.len());
        let removed = active.swap_remove(idx);
        removed.disp.dispose_sync().unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} dispose failed for id={}: {e}", removed.oracle.id));
        // Immediately re-emit a random event to test cache invalidation after unsubscribe.
        let ev = rng.choose(EVENT_POOL);
        check_dispatch(seed, step, &root, &log, &active, ev);
      }
      _ => {
        let ev = rng.choose(EVENT_POOL);
        // Emit twice to exercise both cold resolve and warm wildcard cache hit paths.
        check_dispatch(seed, step, &root, &log, &active, ev);
        check_dispatch(seed, step, &root, &log, &active, ev);
      }
    }
  }

  // Final sweep over every event in the pool to verify full cache/state parity.
  for ev in EVENT_POOL {
    check_dispatch(seed, steps, &root, &log, &active, ev);
  }
}

fn check_dispatch(seed: u64, step: usize, root: &RootHandle, log: &Arc<Mutex<Vec<usize>>>, active: &[ActiveSub], ev: &EventEntry) {
  log.lock().unwrap().clear();
  (ev.emit)(root, step);
  let actual = std::mem::take(&mut *log.lock().unwrap());
  let expected = oracle_expected_order(active, ev.name);
  if actual != expected {
    let subs_debug: Vec<_> = active.iter().map(|s| (&s.oracle.id, &s.oracle.raw_pattern, s.oracle.parsed.canonical(), s.oracle.priority, s.oracle.order)).collect();
    panic!(
      "wildcard dispatch mismatch!\n  seed={seed:#018x} (reproduce with CORDIS_FUZZ_SEED={seed:#018x})\n  step={step}\n  event={:?}\n  expected={expected:?}\n  actual={actual:?}\n  active_subs={subs_debug:?}",
      ev.name
    );
  }
  assert_eq!(root.has_hooks(ev.name), !expected.is_empty(), "has_hooks mismatch at seed={seed:#018x} step={step} event={:?} (expected_count={})", ev.name, expected.len());
}

#[test]
fn differential_wildcard_dispatch_seeded_oracle() {
  let seeds = case_seeds(512, 0x7a1c_0de5_cafe_babe);
  for seed in seeds {
    run_seeded_wildcard_case(seed, 28);
  }
}
