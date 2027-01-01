use std::collections::BTreeMap;

use cordis_spec::{ConfigObject, ConfigValue, ObjectAdditional, SchemaKind, SchemaType, StringCase, cmp_i64_f64, deep_equal};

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
// Naive recursive tree-walking SchemaType validator & resolver (oracle)
// ---------------------------------------------------------------------------

fn naive_validate(schema: &SchemaType, val: &ConfigValue) -> bool {
  naive_eval(schema, val, false).is_ok()
}

fn naive_resolve(schema: &SchemaType, val: &ConfigValue) -> Result<ConfigValue, ()> {
  naive_eval(schema, val, true)
}

fn f64_to_exact_i64(f: f64) -> Option<i64> {
  const I64_MIN_F64: f64 = -9_223_372_036_854_775_808.0;
  if !f.is_finite() || !(I64_MIN_F64..-I64_MIN_F64).contains(&f) {
    return None;
  }
  let i = f as i64;
  ((i as f64) == f).then_some(i)
}

fn naive_eval(schema: &SchemaType, val: &ConfigValue, apply_defaults: bool) -> Result<ConfigValue, ()> {
  match schema.kind() {
    SchemaKind::Null => match val {
      ConfigValue::Null => Ok(val.clone()),
      _ => Err(()),
    },
    SchemaKind::Boolean => match val {
      ConfigValue::Bool(_) => Ok(val.clone()),
      _ => Err(()),
    },
    SchemaKind::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
      let i = match *val {
        ConfigValue::Int(i) => i,
        ConfigValue::Float(f) => f64_to_exact_i64(f).ok_or(())?,
        _ => return Err(()),
      };
      if let Some(lo) = *min
        && i < lo
      {
        return Err(());
      }
      if let Some(hi) = *max
        && i > hi
      {
        return Err(());
      }
      if let Some(lo) = *exclusive_min
        && i <= lo
      {
        return Err(());
      }
      if let Some(hi) = *exclusive_max
        && i >= hi
      {
        return Err(());
      }
      if let Some(step) = *multiple_of
        && (step <= 0 || i % step != 0)
      {
        return Err(());
      }
      Ok(val.clone())
    }
    SchemaKind::Number { min, max, exclusive_min, exclusive_max, multiple_of } => {
      let check_bound = |bound: f64, cmp_fn: fn(std::cmp::Ordering) -> bool| -> bool {
        if bound.is_nan() {
          return false;
        }
        match *val {
          ConfigValue::Int(i) => cmp_i64_f64(i, bound).is_some_and(cmp_fn),
          ConfigValue::Float(f) => f.partial_cmp(&bound).is_some_and(cmp_fn),
          _ => false,
        }
      };
      match *val {
        ConfigValue::Int(_) => {}
        ConfigValue::Float(f) if f.is_finite() => {}
        _ => return Err(()),
      }
      if let Some(lo) = *min
        && !check_bound(lo, |o| o != std::cmp::Ordering::Less)
      {
        return Err(());
      }
      if let Some(hi) = *max
        && !check_bound(hi, |o| o != std::cmp::Ordering::Greater)
      {
        return Err(());
      }
      if let Some(lo) = *exclusive_min
        && !check_bound(lo, |o| o == std::cmp::Ordering::Greater)
      {
        return Err(());
      }
      if let Some(hi) = *exclusive_max
        && !check_bound(hi, |o| o == std::cmp::Ordering::Less)
      {
        return Err(());
      }
      if let Some(step) = *multiple_of {
        if !step.is_finite() || step <= 0.0 {
          return Err(());
        }
        let v = match *val {
          ConfigValue::Int(i) => i as f64,
          ConfigValue::Float(f) => f,
          _ => unreachable!(),
        };
        let q = v / step;
        if (q - q.round()).abs() > 1e-9 {
          return Err(());
        }
      }
      Ok(val.clone())
    }
    SchemaKind::String { min_len, max_len, one_of, format: None, starts_with, ends_with, contains, trim, case } => {
      let ConfigValue::String(raw) = val else { return Err(()) };
      let mut s = if *trim { raw.trim().to_owned() } else { raw.clone() };
      if let Some(c) = *case {
        s = match c {
          StringCase::Lower => s.to_lowercase(),
          StringCase::Upper => s.to_uppercase(),
        };
      }
      let chars = s.chars().count();
      if let Some(lo) = *min_len
        && chars < lo
      {
        return Err(());
      }
      if let Some(hi) = *max_len
        && chars > hi
      {
        return Err(());
      }
      if let Some(p) = starts_with
        && !s.starts_with(p.as_str())
      {
        return Err(());
      }
      if let Some(p) = ends_with
        && !s.ends_with(p.as_str())
      {
        return Err(());
      }
      if let Some(p) = contains
        && !s.contains(p.as_str())
      {
        return Err(());
      }
      if let Some(allowed) = one_of
        && !allowed.iter().any(|a| a == &s)
      {
        return Err(());
      }
      Ok(ConfigValue::String(s))
    }
    SchemaKind::Optional { inner } => {
      if matches!(val, ConfigValue::Null) {
        Ok(ConfigValue::Null)
      } else {
        naive_eval(inner, val, apply_defaults)
      }
    }
    SchemaKind::Const(expected) => {
      if deep_equal(expected, val) {
        Ok(val.clone())
      } else {
        Err(())
      }
    }
    SchemaKind::Enum(vals) => {
      if vals.iter().any(|e| deep_equal(e, val)) {
        Ok(val.clone())
      } else {
        Err(())
      }
    }
    SchemaKind::Array { items, min_items, max_items, unique_items, contains, min_contains, max_contains } => {
      let ConfigValue::Array(arr) = val else { return Err(()) };
      if let Some(lo) = *min_items
        && arr.len() < lo
      {
        return Err(());
      }
      if let Some(hi) = *max_items
        && arr.len() > hi
      {
        return Err(());
      }
      let mut out = Vec::with_capacity(arr.len());
      for item in arr {
        out.push(naive_eval(items, item, apply_defaults)?);
      }
      if *unique_items {
        for i in 0..out.len() {
          for j in (i + 1)..out.len() {
            if deep_equal(&out[i], &out[j]) {
              return Err(());
            }
          }
        }
      }
      if let Some(cs) = contains {
        let min_c = min_contains.unwrap_or(1);
        let max_c = max_contains.unwrap_or(usize::MAX);
        if min_c > max_c {
          return Err(());
        }
        let matches = out.iter().filter(|it| naive_validate(cs, it)).count();
        if matches < min_c || matches > max_c {
          return Err(());
        }
      }
      Ok(ConfigValue::Array(out))
    }
    SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required, dependent_schemas } => {
      let ConfigValue::Object(entries) = val else { return Err(()) };
      if !apply_defaults {
        if let Some(lo) = *min_properties
          && entries.len() < lo
        {
          return Err(());
        }
        if let Some(hi) = *max_properties
          && entries.len() > hi
        {
          return Err(());
        }
      }
      let mut map: BTreeMap<String, ConfigValue> = BTreeMap::new();
      for (k, v) in entries.as_slice() {
        if let Some(f) = fields.get(k) {
          let nv = naive_eval(&f.schema, v, apply_defaults)?;
          map.insert(k.clone(), nv);
        } else {
          match additional {
            ObjectAdditional::Closed => return Err(()),
            ObjectAdditional::Open => {
              map.insert(k.clone(), v.clone());
            }
            ObjectAdditional::Strip => {
              if !apply_defaults {
                map.insert(k.clone(), v.clone());
              }
            }
            ObjectAdditional::Schema(addl_schema) => {
              let nv = naive_eval(addl_schema, v, apply_defaults)?;
              map.insert(k.clone(), nv);
            }
          }
        }
      }
      for (k, f) in fields {
        if !map.contains_key(k) {
          if apply_defaults && let Some(def) = &f.default {
            let resolved_def = naive_eval(&f.schema, def, true)?;
            map.insert(k.clone(), resolved_def);
          } else if f.required {
            return Err(());
          }
        }
      }
      if apply_defaults {
        if let Some(lo) = *min_properties
          && map.len() < lo
        {
          return Err(());
        }
        if let Some(hi) = *max_properties
          && map.len() > hi
        {
          return Err(());
        }
      }
      let mut cur_val = ConfigValue::Object(ConfigObject::from_entries(map.into_iter().collect()));
      if dependent_schemas.is_empty() {
        let cur_obj = cur_val.as_object_ref().unwrap();
        for (trig, reqs) in dependent_required {
          if cur_obj.contains_key(trig) && reqs.iter().any(|r| !cur_obj.contains_key(r)) {
            return Err(());
          }
        }
      } else {
        // Mirror dependent_schemas fixed-point resolution.
        let keys: Vec<&String> = dependent_schemas.keys().collect();
        let max_checks = keys.len().saturating_mul(keys.len());
        let (mut i, mut clean, mut checks, mut mutated) = (0usize, 0usize, 0usize, false);
        while clean < keys.len() && checks < max_checks {
          let trig = keys[i];
          let sub = &dependent_schemas[trig];
          let has_trig = cur_val.as_object_ref().is_some_and(|o| o.contains_key(trig));
          if has_trig {
            let next = naive_eval(sub, &cur_val, apply_defaults)?;
            if next != cur_val {
              cur_val = next;
              mutated = true;
              clean = 1;
            } else {
              clean += 1;
            }
          } else {
            clean += 1;
          }
          checks += 1;
          i = (i + 1) % keys.len();
        }
        if mutated {
          // Re-validate base object constraints on the mutated value.
          naive_eval(schema, &cur_val, false)?;
        } else {
          let cur_obj = cur_val.as_object_ref().unwrap();
          for (trig, reqs) in dependent_required {
            if cur_obj.contains_key(trig) && reqs.iter().any(|r| !cur_obj.contains_key(r)) {
              return Err(());
            }
          }
        }
      }
      Ok(cur_val)
    }
    SchemaKind::Union { variants } => {
      for v in variants {
        if let Ok(out) = naive_eval(v, val, apply_defaults) {
          return Ok(out);
        }
      }
      Err(())
    }
    SchemaKind::OneOf { variants } => {
      let mut found = None;
      for v in variants {
        if let Ok(out) = naive_eval(v, val, apply_defaults) {
          if found.is_some() {
            return Err(());
          }
          found = Some(out);
        }
      }
      found.ok_or(())
    }
    SchemaKind::AllOf { variants } => {
      let mut cur = val.clone();
      let mut last_changed = 0usize;
      for (i, v) in variants.iter().enumerate() {
        let next = naive_eval(v, &cur, apply_defaults)?;
        if next != cur {
          cur = next;
          last_changed = i;
        }
      }
      if last_changed > 0 {
        for v in &variants[..last_changed] {
          naive_eval(v, &cur, false)?;
        }
      }
      Ok(cur)
    }
    SchemaKind::Not { inner } => {
      if naive_validate(inner, val) {
        Err(())
      } else {
        Ok(val.clone())
      }
    }
    SchemaKind::Conditional { if_schema, then_schema, else_schema } => {
      let cond = naive_validate(if_schema, val);
      let branch = if cond { then_schema.as_deref() } else { else_schema.as_deref() };
      let Some(b) = branch else { return Ok(val.clone()) };
      let out = naive_eval(b, val, apply_defaults)?;
      if out != *val {
        let new_cond = naive_validate(if_schema, &out);
        if new_cond != cond
          && let Some(other) = if new_cond { then_schema.as_deref() } else { else_schema.as_deref() }
        {
          naive_eval(other, &out, false)?;
        }
      }
      Ok(out)
    }
    other => panic!("unexpected schema kind in differential generator: {other:?}"),
  }
}

// ---------------------------------------------------------------------------
// Seeded SchemaType & ConfigValue generators
// ---------------------------------------------------------------------------

const FIELD_NAMES: &[&str] = &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
const TAG_VALUES: &[&str] = &["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"];
const STR_WORDS: &[&str] = &["", "x", "foo", "BAR", "  foo  ", "alpha", "beta", "gamma", "t0", "t1"];

fn gen_leaf_schema(rng: &mut SplitMix64) -> SchemaType {
  match rng.next_usize(6) {
    0 => SchemaType::boolean(),
    1 => {
      let lo = rng.next_usize(5) as i64 - 2;
      let hi = lo + rng.next_usize(8) as i64;
      SchemaType::integer_range(Some(lo), Some(hi))
    }
    2 => {
      let min_len = rng.next_usize(3);
      let max_len = min_len + 2 + rng.next_usize(5);
      let mut s = SchemaType::string().min_len(min_len).max_len(max_len);
      if rng.next_usize(4) == 0 {
        s = s.trim();
      }
      if rng.next_usize(4) == 0 {
        s = if rng.next_bool() { s.to_lowercase() } else { s.to_uppercase() };
      }
      s
    }
    3 => {
      let count = 1 + rng.next_usize(4);
      let vals: Vec<&str> = (0..count).map(|_| *rng.choose(STR_WORDS)).collect();
      SchemaType::one_of(vals)
    }
    4 => SchemaType::literal(ConfigValue::Int(rng.next_usize(5) as i64)),
    _ => SchemaType::integer_range(Some(0), Some(10)).optional(),
  }
}

fn gen_default_for_leaf(rng: &mut SplitMix64, schema: &SchemaType) -> ConfigValue {
  match schema.kind() {
    SchemaKind::Null => ConfigValue::Null,
    SchemaKind::Boolean => ConfigValue::Bool(rng.next_bool()),
    SchemaKind::Integer { min, max, .. } => {
      let lo = min.unwrap_or(0);
      let hi = max.unwrap_or(lo + 5);
      let span = (hi - lo + 1).max(1) as usize;
      ConfigValue::Int(lo + rng.next_usize(span) as i64)
    }
    SchemaKind::String { one_of: Some(vs), .. } if !vs.is_empty() => ConfigValue::String(vs[rng.next_usize(vs.len())].clone()),
    SchemaKind::String { min_len, max_len, .. } => {
      let len = min_len.unwrap_or(0).max(1).min(max_len.unwrap_or(4));
      ConfigValue::String("a".repeat(len))
    }
    SchemaKind::Const(v) => v.clone(),
    SchemaKind::Optional { .. } => {
      if rng.next_bool() {
        ConfigValue::Null
      } else {
        ConfigValue::Int(1)
      }
    }
    _ => ConfigValue::Int(0),
  }
}

fn gen_object_schema(rng: &mut SplitMix64, depth: usize, force_lenient: bool) -> SchemaType {
  let mut ob = SchemaType::object();
  // Occasionally generate >= 9 fields to exercise hash-indexed SlotTable lookups.
  let field_count = if depth == 0 && rng.next_usize(8) == 0 { 9 + rng.next_usize(2) } else { 1 + rng.next_usize(4) };
  for name in &FIELD_NAMES[..field_count] {
    let field_schema = if depth < 2 && rng.next_usize(3) == 0 { gen_schema(rng, depth + 1) } else { gen_leaf_schema(rng) };
    let required = rng.next_bool();
    let add_default = !required
      && rng.next_usize(2) == 0
      && matches!(field_schema.kind(), SchemaKind::Boolean | SchemaKind::Integer { .. } | SchemaKind::String { .. } | SchemaKind::Const(_) | SchemaKind::Optional { .. });
    if add_default {
      let def = gen_default_for_leaf(rng, &field_schema);
      ob = ob.field(name, field_schema, required).with_default(def);
    } else {
      ob = ob.field(name, field_schema, required);
    }
  }
  if force_lenient {
    ob = ob.lenient();
  } else {
    ob = match rng.next_usize(4) {
      0 => ob.strict(),
      1 => ob.lenient(),
      2 => ob.strip(),
      _ => ob.catchall(SchemaType::integer_range(Some(-5), Some(10))),
    };
  }
  if rng.next_usize(4) == 0 {
    ob = ob.min_properties(rng.next_usize(3));
  }
  if rng.next_usize(4) == 0 {
    ob = ob.max_properties(2 + rng.next_usize(5));
  }
  if field_count >= 2 && rng.next_usize(4) == 0 {
    ob = ob.dependent_required(FIELD_NAMES[0], [FIELD_NAMES[1]]);
  }
  ob.build()
}

fn gen_tagged_union_schema(rng: &mut SplitMix64, depth: usize) -> SchemaType {
  // Use 2..=10 variants so both linear tag scan and hash-indexed SlotTable (>= 8) are exercised.
  let variant_count = if rng.next_usize(4) == 0 { 8 + rng.next_usize(3) } else { 2 + rng.next_usize(4) };
  let use_const_tag = rng.next_bool();
  let mut variants = Vec::with_capacity(variant_count);
  for tag in &TAG_VALUES[..variant_count] {
    let tag_schema = if use_const_tag { SchemaType::literal(*tag) } else { SchemaType::one_of([*tag]) };
    let payload_schema = if depth < 2 && rng.next_usize(3) == 0 { gen_object_schema(rng, depth + 1, false) } else { gen_leaf_schema(rng) };
    let mut ob = SchemaType::object().required_field("kind", tag_schema).field("val", payload_schema, rng.next_bool());
    if rng.next_bool() {
      ob = ob.field_with_default("extra", SchemaType::integer_range(Some(0), Some(10)), ConfigValue::Int(7));
    }
    ob = match rng.next_usize(3) {
      0 => ob.strict(),
      1 => ob.lenient(),
      _ => ob.strip(),
    };
    variants.push(ob.build());
  }
  if rng.next_bool() { SchemaType::union(variants) } else { SchemaType::one_of_schemas(variants) }
}

fn gen_all_of_schema(rng: &mut SplitMix64, depth: usize) -> SchemaType {
  // Combine 2..=3 lenient object schemas with overlapping fields, defaults, and constraints.
  let count = 2 + rng.next_usize(2);
  let mut variants = Vec::with_capacity(count);
  for _ in 0..count {
    variants.push(gen_object_schema(rng, depth + 1, true));
  }
  if rng.next_usize(3) == 0 {
    variants.push(SchemaType::not(SchemaType::object().required_field("a", SchemaType::literal(ConfigValue::Int(0))).lenient().build()));
  }
  SchemaType::all_of(variants)
}

fn gen_conditional_schema(rng: &mut SplitMix64, depth: usize) -> SchemaType {
  let if_s = SchemaType::object().required_field("a", if rng.next_bool() { SchemaType::literal(ConfigValue::Int(1)) } else { SchemaType::boolean() }).lenient().build();
  let then_s = if rng.next_usize(5) == 0 { None } else { Some(gen_object_schema(rng, depth + 1, true)) };
  let else_s = if rng.next_usize(5) == 0 { None } else { Some(gen_object_schema(rng, depth + 1, true)) };
  SchemaType::conditional(if_s, then_s, else_s)
}

fn gen_not_schema(rng: &mut SplitMix64, depth: usize) -> SchemaType {
  let inner = if depth < 2 && rng.next_bool() { gen_object_schema(rng, depth + 1, true) } else { gen_leaf_schema(rng) };
  SchemaType::not(inner)
}

fn gen_schema(rng: &mut SplitMix64, depth: usize) -> SchemaType {
  if depth >= 3 {
    return gen_leaf_schema(rng);
  }
  match rng.next_usize(6) {
    0 => gen_object_schema(rng, depth, false),
    1 => gen_tagged_union_schema(rng, depth),
    2 => gen_all_of_schema(rng, depth),
    3 => gen_conditional_schema(rng, depth),
    4 => gen_not_schema(rng, depth),
    _ => gen_leaf_schema(rng),
  }
}

fn gen_random_value(rng: &mut SplitMix64, depth: usize) -> ConfigValue {
  let max_kind = if depth >= 2 { 5 } else { 7 };
  match rng.next_usize(max_kind) {
    0 => ConfigValue::Null,
    1 => ConfigValue::Bool(rng.next_bool()),
    2 => ConfigValue::Int(rng.next_usize(15) as i64 - 4),
    3 => ConfigValue::Float((rng.next_usize(20) as f64 - 5.0) * 0.5),
    4 => ConfigValue::String((*rng.choose(STR_WORDS)).to_owned()),
    5 => {
      let n = rng.next_usize(4);
      ConfigValue::Array((0..n).map(|_| gen_random_value(rng, depth + 1)).collect())
    }
    _ => {
      let n = rng.next_usize(5);
      let mut entries = Vec::with_capacity(n + 1);
      if rng.next_bool() {
        entries.push(("kind".to_owned(), ConfigValue::String((*rng.choose(TAG_VALUES)).to_owned())));
      }
      for &k in &FIELD_NAMES[..n] {
        entries.push((k.to_owned(), gen_random_value(rng, depth + 1)));
      }
      ConfigValue::Object(ConfigObject::from_entries(entries))
    }
  }
}

/// Generate a value biased toward matching `schema` (with optional mutations to hit edge cases).
fn gen_guided_value(rng: &mut SplitMix64, schema: &SchemaType, mutate: bool) -> ConfigValue {
  if mutate && rng.next_usize(5) == 0 {
    return gen_random_value(rng, 0);
  }
  match schema.kind() {
    SchemaKind::Null => ConfigValue::Null,
    SchemaKind::Boolean => ConfigValue::Bool(rng.next_bool()),
    SchemaKind::Integer { min, max, .. } => {
      let lo = min.unwrap_or(-2);
      let hi = max.unwrap_or(lo + 6);
      if mutate && rng.next_usize(4) == 0 {
        ConfigValue::Int(hi + 1)
      } else {
        let span = (hi - lo + 1).max(1) as usize;
        ConfigValue::Int(lo + rng.next_usize(span) as i64)
      }
    }
    SchemaKind::String { one_of: Some(vs), .. } if !vs.is_empty() => {
      if mutate && rng.next_usize(4) == 0 {
        ConfigValue::String("nope".to_owned())
      } else {
        ConfigValue::String(vs[rng.next_usize(vs.len())].clone())
      }
    }
    SchemaKind::String { min_len, max_len, trim, case, .. } => {
      let base = *rng.choose(STR_WORDS);
      let mut s = if base.len() < min_len.unwrap_or(0) { "a".repeat(min_len.unwrap_or(1)) } else { base.to_owned() };
      if let Some(hi) = max_len
        && s.chars().count() > *hi
      {
        s = s.chars().take(*hi).collect();
      }
      if *trim && rng.next_bool() {
        s = format!(" {s} ");
      }
      if case.is_some() && rng.next_bool() {
        s = s.to_uppercase();
      }
      ConfigValue::String(s)
    }
    SchemaKind::Const(v) => v.clone(),
    SchemaKind::Optional { inner } => {
      if rng.next_usize(3) == 0 {
        ConfigValue::Null
      } else {
        gen_guided_value(rng, inner, mutate)
      }
    }
    SchemaKind::Object { fields, additional, .. } => {
      let mut entries = Vec::new();
      for (k, f) in fields {
        let include = if f.required { !(mutate && rng.next_usize(6) == 0) } else { rng.next_bool() };
        if include {
          entries.push((k.clone(), gen_guided_value(rng, &f.schema, mutate)));
        }
      }
      if rng.next_usize(3) == 0 {
        let extra_val = match additional {
          ObjectAdditional::Schema(s) if !mutate => gen_guided_value(rng, s, false),
          _ => ConfigValue::Int(rng.next_usize(12) as i64 - 2),
        };
        entries.push(("unknown_extra".to_owned(), extra_val));
      }
      ConfigValue::Object(ConfigObject::from_entries(entries))
    }
    SchemaKind::Union { variants } | SchemaKind::OneOf { variants } if !variants.is_empty() => {
      let v = &variants[rng.next_usize(variants.len())];
      gen_guided_value(rng, v, mutate)
    }
    SchemaKind::AllOf { variants } if !variants.is_empty() => {
      // Merge object fields from all variants to construct a realistic candidate.
      let mut merged: BTreeMap<String, ConfigValue> = BTreeMap::new();
      for v in variants {
        if let ConfigValue::Object(obj) = gen_guided_value(rng, v, mutate) {
          for (k, val) in obj.as_slice() {
            merged.entry(k.clone()).or_insert_with(|| val.clone());
          }
        }
      }
      ConfigValue::Object(ConfigObject::from_entries(merged.into_iter().collect()))
    }
    SchemaKind::Conditional { then_schema, else_schema, .. } => {
      let mut merged: BTreeMap<String, ConfigValue> = BTreeMap::new();
      if rng.next_bool() {
        merged.insert("a".to_owned(), if rng.next_bool() { ConfigValue::Int(1) } else { ConfigValue::Bool(true) });
      }
      let branch = if rng.next_bool() { then_schema.as_deref() } else { else_schema.as_deref() };
      if let Some(b) = branch
        && let ConfigValue::Object(obj) = gen_guided_value(rng, b, mutate)
      {
        for (k, val) in obj.as_slice() {
          merged.entry(k.clone()).or_insert_with(|| val.clone());
        }
      }
      ConfigValue::Object(ConfigObject::from_entries(merged.into_iter().collect()))
    }
    SchemaKind::Not { .. } => gen_random_value(rng, 0),
    _ => gen_random_value(rng, 0),
  }
}

fn run_seeded_schema_case(seed: u64) {
  let mut rng = SplitMix64::new(seed);
  let schema = gen_schema(&mut rng, 0);
  let compiled = schema.compile();

  // Test 6 candidate inputs per seeded schema (guided valid-biased, mutated, and pure random).
  for sample_idx in 0..6 {
    let val = match sample_idx {
      0..=1 => gen_guided_value(&mut rng, &schema, false),
      2..=3 => gen_guided_value(&mut rng, &schema, true),
      _ => gen_random_value(&mut rng, 0),
    };

    let compiled_valid = compiled.validate(&val);
    let oracle_valid = naive_validate(&schema, &val);
    if compiled_valid.is_ok() != oracle_valid {
      panic!(
        "CompiledSchema::validate mismatch!\n  seed={seed:#018x} (reproduce with CORDIS_FUZZ_SEED={seed:#018x})\n  sample={sample_idx}\n  schema={schema:?}\n  value={val:?}\n  compiled_validate={compiled_valid:?}\n  oracle_validate={oracle_valid}"
      );
    }

    let compiled_res = compiled.resolve(&val);
    let oracle_res = naive_resolve(&schema, &val);
    match (&compiled_res, &oracle_res) {
      (Ok(cv), Ok(ov)) => {
        if !deep_equal(cv, ov) {
          panic!(
            "CompiledSchema::resolve value mismatch!\n  seed={seed:#018x} (reproduce with CORDIS_FUZZ_SEED={seed:#018x})\n  sample={sample_idx}\n  schema={schema:?}\n  input={val:?}\n  compiled_resolved={cv:?}\n  oracle_resolved={ov:?}"
          );
        }
      }
      (Err(_), Err(_)) => {}
      _ => {
        panic!(
          "CompiledSchema::resolve outcome mismatch!\n  seed={seed:#018x} (reproduce with CORDIS_FUZZ_SEED={seed:#018x})\n  sample={sample_idx}\n  schema={schema:?}\n  input={val:?}\n  compiled_resolve={compiled_res:?}\n  oracle_resolve={oracle_res:?}"
        );
      }
    }
  }
}

#[test]
fn differential_compiled_schema_seeded_oracle() {
  let seeds = case_seeds(512, 0x5ec0_de55_1234_9876);
  for seed in seeds {
    run_seeded_schema_case(seed);
  }
}

#[test]
fn differential_null_and_nullable_oracle() {
  let schemas = [
    SchemaType::null(),
    SchemaType::string().nullable(),
    SchemaType::integer_range(Some(0), Some(5)).nullable(),
    SchemaType::null().nullable(),
    SchemaType::string().nullable().nullable(),
    SchemaType::string().optional().nullable(),
    SchemaType::string().nullable().optional(),
    SchemaType::union([SchemaType::null(), SchemaType::boolean(), SchemaType::integer()]),
    SchemaType::one_of_schemas([SchemaType::null(), SchemaType::string()]),
    SchemaType::one_of_schemas([SchemaType::null(), SchemaType::literal(ConfigValue::Null)]),
    SchemaType::not(SchemaType::null()),
  ];
  let values = [
    ConfigValue::Null,
    ConfigValue::Bool(true),
    ConfigValue::Int(3),
    ConfigValue::Int(9),
    ConfigValue::Float(1.5),
    ConfigValue::String("ok".to_owned()),
    ConfigValue::Array(vec![]),
    ConfigValue::Object(ConfigObject::new()),
  ];
  for schema in &schemas {
    let compiled = schema.compile();
    for val in &values {
      assert_eq!(compiled.validate(val).is_ok(), naive_validate(schema, val), "validate mismatch for schema={schema:?} val={val:?}");
      match (compiled.resolve(val), naive_resolve(schema, val)) {
        (Ok(cv), Ok(ov)) => assert!(deep_equal(&cv, &ov), "resolve value mismatch for schema={schema:?} val={val:?}: {cv:?} vs {ov:?}"),
        (Err(_), Err(_)) => {}
        (c, o) => panic!("resolve outcome mismatch for schema={schema:?} val={val:?}: {c:?} vs {o:?}"),
      }
    }
  }
}
