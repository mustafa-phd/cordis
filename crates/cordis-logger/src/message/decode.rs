use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};

use super::{
  Bindings, LOG_ENTRY_BASE_BYTES, LOG_VALUE_BASE_BYTES, LogValue, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES,
  MAX_LOG_TOTAL_BYTES, MAX_LOG_VALUE_DEPTH, MESSAGE_FIELDS, Message,
};
use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES};

thread_local! {
  static DECODE_STATE: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
}
struct BudgetGuard(bool);
impl BudgetGuard {
  #[inline]
  fn enter() -> Self {
    let owned = DECODE_STATE.get().is_none();
    if owned {
      DECODE_STATE.set(Some((MAX_LOG_TOTAL_BYTES, 0)));
    }
    Self(owned)
  }
}
impl Drop for BudgetGuard {
  fn drop(&mut self) {
    if self.0 {
      DECODE_STATE.set(None);
    }
  }
}
struct DepthGuard(usize);
impl DepthGuard {
  #[inline]
  fn enter<E: de::Error>(msg: &str) -> Result<Self, E> {
    let (rem, depth) = DECODE_STATE.get().unwrap_or((MAX_LOG_TOTAL_BYTES, 0));
    if depth >= MAX_LOG_VALUE_DEPTH {
      return Err(E::custom(msg));
    }
    DECODE_STATE.set(Some((rem, depth + 1)));
    Ok(Self(depth))
  }
}
impl Drop for DepthGuard {
  fn drop(&mut self) {
    if let Some((rem, _)) = DECODE_STATE.get() {
      DECODE_STATE.set(Some((rem, self.0)));
    }
  }
}
#[inline]
fn charge_budget<E: de::Error>(bytes: usize) -> Result<(), E> {
  let (rem, depth) = DECODE_STATE.get().unwrap_or((MAX_LOG_TOTAL_BYTES, 0));
  let next = rem.checked_sub(bytes).ok_or_else(|| E::custom("log payload exceeds maximum total byte budget"))?;
  DECODE_STATE.set(Some((next, depth)));
  Ok(())
}
#[inline]
fn cap_budget_hint(hint: Option<usize>, max_len: usize, elem_bytes: usize) -> usize {
  let rem = DECODE_STATE.get().map_or(MAX_LOG_TOTAL_BYTES, |(r, _)| r);
  hint.unwrap_or(0).min(max_len).min(rem.checked_div(elem_bytes).unwrap_or(max_len))
}
struct RejectExcess;
impl<'de> Deserialize<'de> for RejectExcess {
  fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
    Err(de::Error::custom("log collection exceeds maximum length"))
  }
}
struct BoundedStr<T, const MAX: usize, const BASE: usize>(T);
impl<'de, T: From<String> + for<'s> From<&'s str>, const MAX: usize, const BASE: usize> Deserialize<'de> for BoundedStr<T, MAX, BASE> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize, const BASE: usize>(std::marker::PhantomData<T>);
    impl<T: From<String> + for<'s> From<&'s str>, const MAX: usize, const BASE: usize> Visitor<'_> for V<T, MAX, BASE> {
      type Value = BoundedStr<T, MAX, BASE>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded string")
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        charge_budget(BASE.saturating_add(v.len()))?;
        Ok(BoundedStr(T::from(v)))
      }
      fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        charge_budget(BASE.saturating_add(v.len()))?;
        Ok(BoundedStr(T::from(v)))
      }
    }
    d.deserialize_str(V(std::marker::PhantomData))
  }
}
type BoundedKey = BoundedStr<String, MAX_LOG_KEY_BYTES, { size_of::<String>() }>;
type BoundedSpanItem = BoundedStr<Arc<str>, MAX_SPAN_NAME_BYTES, { size_of::<Arc<str>>() }>;
struct BoundedVec<T, const MAX: usize, const ITEM_BASE: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const MAX: usize, const ITEM_BASE: usize> Deserialize<'de> for BoundedVec<T, MAX, ITEM_BASE> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize, const ITEM_BASE: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize, const ITEM_BASE: usize> Visitor<'de> for V<T, MAX, ITEM_BASE> {
      type Value = BoundedVec<T, MAX, ITEM_BASE>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded sequence")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(cap_budget_hint(seq.size_hint(), MAX, ITEM_BASE));
        while items.len() < MAX {
          let Some(item) = seq.next_element()? else { return Ok(BoundedVec(items)) };
          items.push(item);
        }
        let _ = seq.next_element::<RejectExcess>()?;
        Ok(BoundedVec(items))
      }
    }
    d.deserialize_seq(V(std::marker::PhantomData))
  }
}
struct BoundedLogArray(Vec<LogValue>);
impl<'de> Deserialize<'de> for BoundedLogArray {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _depth = DepthGuard::enter("log value exceeds maximum nesting depth")?;
    BoundedVec::<LogValue, MAX_LOG_ARRAY_LEN, LOG_VALUE_BASE_BYTES>::deserialize(d).map(|v| Self(v.0))
  }
}
struct BoundedLogObject(BTreeMap<String, LogValue>);
impl<'de> Deserialize<'de> for BoundedLogObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _depth = DepthGuard::enter("log value exceeds maximum nesting depth")?;
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BoundedLogObject;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded map of log object entries")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        for _ in 0..MAX_LOG_OBJECT_ENTRIES {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValue>()? else { return Ok(BoundedLogObject(out)) };
          out.insert(k.0, v);
        }
        let _ = map.next_key::<RejectExcess>()?;
        Ok(BoundedLogObject(out))
      }
    }
    d.deserialize_map(V)
  }
}
#[derive(Deserialize)]
#[serde(rename = "LogValue")]
enum LogValueWire {
  String(BoundedStr<String, MAX_LOG_STRING_BYTES, 0>),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
  Array(BoundedLogArray),
  Object(BoundedLogObject),
}
impl<'de> Deserialize<'de> for LogValue {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    charge_budget(LOG_VALUE_BASE_BYTES)?;
    Ok(match LogValueWire::deserialize(deserializer)? {
      LogValueWire::String(s) => Self::String(s.0),
      LogValueWire::Int(v) => Self::Int(v),
      LogValueWire::Uint(v) => Self::Uint(v),
      LogValueWire::Float(v) => Self::Float(v),
      LogValueWire::Bool(v) => Self::Bool(v),
      LogValueWire::Null => Self::Null,
      LogValueWire::Array(a) => Self::Array(a.0),
      LogValueWire::Object(o) => Self::Object(o.0),
    })
  }
}
impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = Bindings;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded bindings map")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::with_capacity(cap_budget_hint(map.size_hint(), MAX_LOG_BINDINGS, LOG_ENTRY_BASE_BYTES));
        while entries.len() < MAX_LOG_BINDINGS {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValue>()? else { break };
          entries.push((k.0, v));
        }
        if entries.len() >= MAX_LOG_BINDINGS {
          let _ = map.next_key::<RejectExcess>()?;
        }
        if entries.len() >= 2 {
          entries.sort_by(|a, b| a.0.cmp(&b.0));
          let mut w = 0usize;
          for r in 0..entries.len() {
            if w > 0 && entries[w - 1].0 == entries[r].0 {
              entries[w - 1].1 = std::mem::replace(&mut entries[r].1, LogValue::Null);
            } else {
              if w != r {
                entries.swap(w, r);
              }
              w += 1;
            }
          }
          entries.truncate(w);
        }
        Ok(Bindings::from_flat(entries))
      }
    }
    d.deserialize_map(V)
  }
}
type BoundedName = BoundedStr<Arc<str>, MAX_SPAN_NAME_BYTES, 0>;
type BoundedArgs = BoundedVec<LogValue, MAX_LOG_ARGS, LOG_VALUE_BASE_BYTES>;
type BoundedSpanNames = BoundedVec<BoundedSpanItem, MAX_SPAN_CHAIN_DEPTH, { size_of::<Arc<str>>() }>;

#[derive(Deserialize)]
#[serde(rename = "MessageWire")]
struct MessageWireDe {
  sn: u64,
  ts: u64,
  name: BoundedName,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: BoundedArgs,
  #[serde(default)]
  bindings: Bindings,
  #[serde(default)]
  trace_id: Option<[u8; 16]>,
  #[serde(default)]
  span_id: Option<[u8; 8]>,
  #[serde(default)]
  trace_flags: u8,
  #[serde(default)]
  span_name: Option<BoundedName>,
  #[serde(default)]
  span_names: Option<BoundedSpanNames>,
}
impl From<MessageWireDe> for Message {
  fn from(mut w: MessageWireDe) -> Self {
    w.bindings.span_names = w.span_names.map(|v| v.0.into_iter().map(|s| s.0).collect::<Vec<_>>().into());
    Self {
      sn: w.sn,
      ts: w.ts,
      name: w.name.0,
      kind: w.kind,
      level: w.level,
      args: w.args.0,
      bindings: w.bindings,
      trace_id: w.trace_id,
      span_id: w.span_id,
      trace_flags: w.trace_flags,
      span_name: w.span_name.map(|s| s.0),
    }
  }
}
struct BoundedIgnored;
macro_rules! ignore_scalars { ($($m:ident($($t:ty)?));* $(;)?) => { $(fn $m<E: de::Error>(self $(, _: $t)?) -> Result<Self::Value, E> { charge_budget(LOG_VALUE_BASE_BYTES).map(|()| BoundedIgnored) })* }; }
impl<'de> Deserialize<'de> for BoundedIgnored {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BoundedIgnored;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded ignored value")
      }
      ignore_scalars!(visit_bool(bool); visit_i64(i64); visit_i128(i128); visit_u64(u64); visit_u128(u128); visit_f64(f64); visit_none(); visit_unit());
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES.saturating_add(v.len())).map(|()| BoundedIgnored)
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES.saturating_add(v.len())).map(|()| BoundedIgnored)
      }
      fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        BoundedIgnored::deserialize(d)
      }
      fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        BoundedIgnored::deserialize(d)
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        charge_budget(LOG_VALUE_BASE_BYTES)?;
        while seq.next_element::<BoundedIgnored>()?.is_some() {}
        Ok(BoundedIgnored)
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let _d = DepthGuard::enter("ignored field exceeds maximum nesting depth")?;
        charge_budget(LOG_VALUE_BASE_BYTES)?;
        while map.next_entry::<BoundedIgnored, BoundedIgnored>()?.is_some() {}
        Ok(BoundedIgnored)
      }
    }
    d.deserialize_any(V)
  }
}
struct FieldKey(Option<&'static str>);
impl<'de> Deserialize<'de> for FieldKey {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl Visitor<'_> for V {
      type Value = FieldKey;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Message field identifier")
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if let Some(&known) = MESSAGE_FIELDS.iter().find(|&&f| f == v) {
          return Ok(FieldKey(Some(known)));
        }
        charge_budget(size_of::<String>().saturating_add(v.len())).map(|()| FieldKey(None))
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        std::str::from_utf8(v).map_or_else(|_| charge_budget(size_of::<String>().saturating_add(v.len())).map(|()| FieldKey(None)), |s| self.visit_str(s))
      }
      fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        charge_budget(LOG_VALUE_BASE_BYTES).map(|()| FieldKey(None))
      }
    }
    d.deserialize_identifier(V)
  }
}
impl<'de> Deserialize<'de> for Message {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let _guard = BudgetGuard::enter();
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = Message;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct MessageWire")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        MessageWireDe::deserialize(de::value::SeqAccessDeserializer::new(seq)).map(Into::into)
      }
      fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        struct BudgetMap<A>(A, bool);
        impl<'de, A: MapAccess<'de>> MapAccess<'de> for BudgetMap<A> {
          type Error = A::Error;
          fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
            let Some(FieldKey(known)) = self.0.next_key::<FieldKey>()? else { return Ok(None) };
            self.1 = known.is_none();
            seed.deserialize(de::IntoDeserializer::into_deserializer(known.unwrap_or(""))).map(Some)
          }
          fn next_value_seed<Val: de::DeserializeSeed<'de>>(&mut self, seed: Val) -> Result<Val::Value, Self::Error> {
            if self.1 {
              let _ = self.0.next_value::<BoundedIgnored>()?;
              seed.deserialize(de::value::UnitDeserializer::new())
            } else {
              self.0.next_value_seed(seed)
            }
          }
        }
        MessageWireDe::deserialize(de::value::MapAccessDeserializer::new(BudgetMap(map, false))).map(Into::into)
      }
    }
    deserializer.deserialize_struct("MessageWire", MESSAGE_FIELDS, V)
  }
}
