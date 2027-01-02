mod object;
pub use object::ConfigObject;
use object::wymix;
pub(crate) use object::{EMPTY_SLOT, I64_MIN_F64, SerdeGuard, SlotTable, f64_as_exact_i64, guarded, hash_seed, hash_str_with_seed, set_slot_in, slot_table_cap, try_lookup_or_empty_slice};

use crate::schema::MAX_SCHEMA_DEPTH;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

impl PartialEq for ConfigValue {
  fn eq(&self, other: &Self) -> bool {
    deep_equal(self, other)
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathSegment {
  Key(String),
  Index(usize),
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConfigValue {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
  Array(#[serde(with = "guarded")] Vec<ConfigValue>),
  Object(ConfigObject),
}
impl ConfigValue {
  pub fn object(entries: impl Into<ConfigObject>) -> Self {
    Self::Object(entries.into())
  }
  pub fn is_null(&self) -> bool {
    matches!(self, Self::Null)
  }
  pub fn get(&self, key: &str) -> Option<&ConfigValue> {
    self.as_object_ref()?.get(key)
  }
  pub fn spec_id(&self) -> Option<&str> {
    self.get("id").and_then(Self::as_str).filter(|s| !s.is_empty())
  }
  pub fn spec_name(&self) -> Option<&str> {
    self.get("name").and_then(Self::as_str)
  }
  pub fn as_f64(&self) -> Option<f64> {
    if let Self::Float(v) = *self { Some(v) } else { self.as_i64().map(|v| v as f64) }
  }
  #[inline]
  pub(super) fn kind_idx(&self) -> usize {
    match self {
      Self::Null => 0,
      Self::Bool(_) => 1,
      Self::Int(_) | Self::Float(_) => 2,
      Self::String(_) => 3,
      Self::Array(_) => 4,
      Self::Object(_) => 5,
    }
  }
  pub fn kind(&self) -> &'static str {
    ["null", "boolean", "number", "string", "array", "object"][self.kind_idx()]
  }
  pub fn get_path(&self, path: &[PathSegment]) -> Option<&ConfigValue> {
    path.iter().try_fold(self, |cur, seg| match seg {
      PathSegment::Key(k) => cur.get(k),
      PathSegment::Index(i) => cur.as_array()?.get(*i),
    })
  }
  pub fn get_mut(&mut self, key: &str) -> Option<&mut ConfigValue> {
    self.as_object_mut()?.get_mut(key)
  }
  pub fn set_field(&mut self, key: impl Into<String>, value: ConfigValue) {
    _ = self.as_object_mut().map(|e| e.insert(key, value));
  }
}
macro_rules! impl_cv_accessors {
  ($(ref $m:ident -> $r:ty => $v:ident;)* $(copy $cm:ident -> $cr:ty => $cv:ident;)* $(mut $mm:ident -> $mr:ty => $mv:ident;)*) => {
    impl ConfigValue {
      $(pub fn $m(&self) -> Option<$r> { match self { Self::$v(v) => Some(v), _ => None } })*
      $(pub fn $cm(&self) -> Option<$cr> { match self { Self::$cv(v) => Some(*v), _ => None } })*
      $(pub fn $mm(&mut self) -> Option<$mr> { match self { Self::$mv(v) => Some(v), _ => None } })*
    }
  };
}
impl_cv_accessors! {
  ref as_object_ref -> &ConfigObject => Object;
  ref as_object -> &[(String, ConfigValue)] => Object;
  ref as_array -> &[ConfigValue] => Array;
  ref as_str -> &str => String;
  copy as_bool -> bool => Bool;
  copy as_i64 -> i64 => Int;
  mut as_object_mut -> &mut ConfigObject => Object;
  mut as_array_mut -> &mut Vec<ConfigValue> => Array;
}
macro_rules! impl_from_cv {
  ($($t:ty => $v:ident $(.$m:ident())?),+ $(,)?) => {
    $(impl From<$t> for ConfigValue { fn from(v: $t) -> Self { Self::$v(v $(.$m())?) } })+
  };
}
impl_from_cv!(bool => Bool, i64 => Int, f64 => Float, String => String, &str => String.into(), Vec<ConfigValue> => Array, ConfigObject => Object);
pub fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  match f {
    f if f.is_nan() => None,
    f if f < I64_MIN_F64 => Some(Ordering::Greater),
    f if f >= -I64_MIN_F64 => Some(Ordering::Less),
    f => Some(i.cmp(&(f as i64))).filter(|&o| o != Ordering::Equal).or_else(|| 0.0_f64.partial_cmp(&(f - (f as i64) as f64))),
  }
}
const INLINE_EQ_DEPTH: usize = 32;
pub fn deep_equal(a: &ConfigValue, b: &ConfigValue) -> bool {
  eq_pair::<false>(a, b, 0, &mut 0) == Ok(true)
}
pub(crate) fn deep_equal_budgeted(a: &ConfigValue, b: &ConfigValue, depth: usize, steps: &mut usize) -> Result<bool, bool> {
  eq_pair::<true>(a, b, depth, steps)
}
#[inline(always)]
fn charge_budget(depth: usize, steps: &mut usize) -> Result<(), bool> {
  if depth >= MAX_SCHEMA_DEPTH {
    return Err(false);
  }
  if *steps == 0 {
    return Err(true);
  }
  *steps -= 1;
  Ok(())
}
#[inline(always)]
fn eq_pair<const BUDGETED: bool>(a: &ConfigValue, b: &ConfigValue, depth: usize, steps: &mut usize) -> Result<bool, bool> {
  if BUDGETED {
    charge_budget(depth, steps)?;
  }
  eq_flat(a, b).map_or_else(|| eq_containers::<BUDGETED>(a, b, depth, steps), Ok)
}
#[inline(always)]
fn eq_child<const BUDGETED: bool>(a: &ConfigValue, b: &ConfigValue, next_d: usize, steps: &mut usize) -> Result<bool, bool> {
  if BUDGETED {
    if *steps == 0 {
      return Err(true);
    }
    *steps -= 1;
  }
  match eq_flat(a, b) {
    Some(res) => Ok(res),
    None if BUDGETED && next_d >= MAX_SCHEMA_DEPTH => Err(false),
    None => eq_containers::<BUDGETED>(a, b, next_d, steps),
  }
}
#[inline(always)]
fn eq_flat(a: &ConfigValue, b: &ConfigValue) -> Option<bool> {
  use ConfigValue as V;
  match (a, b) {
    (V::Null, V::Null) => Some(true),
    (V::Bool(x), V::Bool(y)) => Some(x == y),
    (V::Int(x), V::Int(y)) => Some(x == y),
    (V::Float(x), V::Float(y)) => Some((x.is_nan() && y.is_nan()) || x == y),
    (V::Int(x), V::Float(y)) | (V::Float(y), V::Int(x)) => Some(cmp_i64_f64(*x, *y) == Some(Ordering::Equal)),
    (V::String(x), V::String(y)) => Some(x == y),
    (V::Array(x), V::Array(y)) => (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty()),
    (V::Object(x), V::Object(y)) => x.ptr_eq(y).then_some(true).or_else(|| (x.len() != y.len() || x.is_empty()).then_some(x.is_empty() && y.is_empty())),
    _ => Some(false),
  }
}
#[inline]
fn eq_objects<'a>(x: &'a ConfigObject, y: &'a ConfigObject, mut cmp: impl FnMut(&'a ConfigValue, &'a ConfigValue) -> Result<bool, bool>) -> Result<bool, bool> {
  let (xs, ys, mut i) = (x.as_slice(), y.as_slice(), 0);
  while i < xs.len() && ys[i].0.as_bytes() == xs[i].0.as_bytes() {
    if !cmp(&xs[i].1, &ys[i].1)? {
      return Ok(false);
    }
    i += 1;
  }
  if i == xs.len() {
    return Ok(true);
  }
  let indexed = y.0.as_deref().filter(|yd| !yd.1.0.is_empty()).map(|yd| (yd, hash_seed()));
  for (k, v) in &xs[i..] {
    let yv = match indexed {
      Some((yd, seed)) => {
        let Some(j) = yd.1.get_hashed(hash_str_with_seed(k, seed), |j| yd.0[j].0.as_bytes() == k.as_bytes()) else { return Ok(false) };
        &yd.0[j].1
      }
      None => {
        let Some((_, yv)) = ys.iter().find(|(yk, _)| yk.as_bytes() == k.as_bytes()) else { return Ok(false) };
        yv
      }
    };
    if !cmp(v, yv)? {
      return Ok(false);
    }
  }
  Ok(true)
}
fn eq_containers<const BUDGETED: bool>(a: &ConfigValue, b: &ConfigValue, depth: usize, steps: &mut usize) -> Result<bool, bool> {
  if !BUDGETED && depth >= INLINE_EQ_DEPTH {
    return Ok(eq_loop(a, b));
  }
  let next_d = depth + 1;
  match (a, b) {
    (ConfigValue::Array(x), ConfigValue::Array(y)) => {
      for (p, q) in x.iter().zip(y) {
        if !eq_child::<BUDGETED>(p, q, next_d, steps)? {
          return Ok(false);
        }
      }
      Ok(true)
    }
    (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, |p, q| eq_child::<BUDGETED>(p, q, next_d, steps)),
    _ => Ok(false),
  }
}
#[cold]
#[inline(never)]
fn eq_loop(a: &ConfigValue, b: &ConfigValue) -> bool {
  let mut st = vec![(a, b)];
  while let Some((a, b)) = st.pop() {
    let ok = match (a, b) {
      (ConfigValue::Array(x), ConfigValue::Array(y)) => {
        let mut all = true;
        for (p, q) in x.iter().zip(y) {
          if !eq_flat(p, q).unwrap_or_else(|| (st.push((p, q)), true).1) {
            all = false;
            break;
          }
        }
        all
      }
      (ConfigValue::Object(x), ConfigValue::Object(y)) => eq_objects(x, y, |p, q| Ok(eq_flat(p, q).unwrap_or_else(|| (st.push((p, q)), true).1))) == Ok(true),
      _ => false,
    };
    if !ok {
      return false;
    }
  }
  true
}
pub(crate) fn hash_config_value_budgeted(v: &ConfigValue, depth: usize, seed: u64, steps: &mut usize) -> Result<u64, bool> {
  charge_budget(depth, steps)?;
  let hi = |i: i64| wymix((i as u64) ^ seed, 0xe703_7ed1_a0b4_28db);
  Ok(match v {
    ConfigValue::Null => wymix(0x1001, seed),
    ConfigValue::Bool(b) => wymix(0x2000 | u64::from(*b), seed),
    ConfigValue::Int(i) => hi(*i),
    ConfigValue::Float(f) if f.is_nan() => wymix(0x3001, seed),
    ConfigValue::Float(f) => f64_as_exact_i64(*f).map_or_else(|| wymix(0x3003 ^ seed, f.to_bits()), hi),
    ConfigValue::String(s) => wymix(0x4001, hash_str_with_seed(s, seed)),
    ConfigValue::Array(items) => {
      let mut h = wymix(0x5001 ^ seed, items.len() as u64);
      for it in items {
        h = wymix(h ^ 0x9e37_79b9_7f4a_7c15, hash_config_value_budgeted(it, depth + 1, seed, steps)?);
      }
      h
    }
    ConfigValue::Object(o) => {
      let mut acc = 0u64;
      for (k, val) in o.as_slice() {
        acc = acc.wrapping_add(wymix(hash_str_with_seed(k, seed) ^ 0x6001, hash_config_value_budgeted(val, depth + 1, seed, steps)?));
      }
      wymix(0x6002 ^ seed ^ (o.len() as u64), acc)
    }
  })
}
