use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_integrity::codec::{DepthGuard, DepthState, DepthWrap, WrapState};
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};

use super::{
  Bindings, LOG_VALUE_BASE_BYTES, LogValue, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_FILE_BYTES, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES,
  MAX_LOG_TOTAL_BYTES, MAX_LOG_VALUE_DEPTH, MESSAGE_FIELDS, Message,
};
use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES, TraceState};

struct LoggerDecodeState {
  depth: DepthState,
  rem_bytes: Cell<usize>,
}

impl LoggerDecodeState {
  const fn new() -> Self {
    Self { depth: DepthState::new(MAX_LOG_VALUE_DEPTH), rem_bytes: Cell::new(MAX_LOG_TOTAL_BYTES) }
  }

  #[inline(always)]
  fn charge<E: de::Error>(&self, bytes: usize) -> Result<(), E> {
    let next = self.rem_bytes.get().checked_sub(bytes).ok_or_else(|| E::custom("log payload exceeds maximum total byte budget"))?;
    self.rem_bytes.set(next);
    Ok(())
  }
}

impl<'de> WrapState<'de> for LoggerDecodeState {
  #[inline(always)]
  fn enter_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    Ok(DepthGuard::noop())
  }
  #[inline(always)]
  fn enter_visitor_depth<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
    self.depth.enter_with_msg("log value exceeds maximum nesting depth")
  }
  #[inline(always)]
  fn charge_scalar<E: de::Error>(&self) -> Result<(), E> {
    self.charge(LOG_VALUE_BASE_BYTES)
  }
  #[inline(always)]
  fn charge_str<E: de::Error>(&self, len: usize) -> Result<(), E> {
    self.charge(LOG_VALUE_BASE_BYTES.saturating_add(len))
  }
  #[inline(always)]
  fn charge_bytes<E: de::Error>(&self, len: usize) -> Result<(), E> {
    self.charge(LOG_VALUE_BASE_BYTES.saturating_add(len))
  }
  #[inline(always)]
  fn charge_container<E: de::Error>(&self) -> Result<(), E> {
    self.charge(LOG_VALUE_BASE_BYTES)
  }
  #[inline(always)]
  fn cap_size_hint(&self, hint: Option<usize>) -> Option<usize> {
    hint.map(|h| h.min(self.rem_bytes.get() / LOG_VALUE_BASE_BYTES))
  }
  #[inline(always)]
  fn visit_ignored_any(&self) -> bool {
    true
  }
}

struct RejectExcess;
impl<'de> Deserialize<'de> for RejectExcess {
  fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
    Err(de::Error::custom("log collection exceeds maximum length"))
  }
}

struct BoundedStr<T, const MAX: usize>(T);
impl<'de, T: From<String> + for<'s> From<&'s str>, const MAX: usize> Deserialize<'de> for BoundedStr<T, MAX> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize>(std::marker::PhantomData<T>);
    impl<T: From<String> + for<'s> From<&'s str>, const MAX: usize> Visitor<'_> for V<T, MAX> {
      type Value = BoundedStr<T, MAX>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded string")
      }
      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        Ok(BoundedStr(T::from(v)))
      }
      fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.len() > MAX {
          return Err(E::custom("log string exceeds maximum byte length"));
        }
        Ok(BoundedStr(T::from(v)))
      }
    }
    d.deserialize_str(V(std::marker::PhantomData))
  }
}

type BoundedKey = BoundedStr<String, MAX_LOG_KEY_BYTES>;
type BoundedName = BoundedStr<Arc<str>, MAX_SPAN_NAME_BYTES>;

struct BoundedVec<T, const MAX: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for BoundedVec<T, MAX> {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V<T, const MAX: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for V<T, MAX> {
      type Value = BoundedVec<T, MAX>;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded sequence")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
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

struct BoundedLogObject(BTreeMap<String, LogValue>);
impl<'de> Deserialize<'de> for BoundedLogObject {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BoundedLogObject;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded map of log object entries")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        for _ in 0..MAX_LOG_OBJECT_ENTRIES {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValueInner>()? else { return Ok(BoundedLogObject(out)) };
          out.insert(k.0, v.into());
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
enum LogValueInner {
  String(BoundedStr<String, MAX_LOG_STRING_BYTES>),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
  Array(BoundedVec<LogValueInner, MAX_LOG_ARRAY_LEN>),
  Object(BoundedLogObject),
}

impl From<LogValueInner> for LogValue {
  fn from(v: LogValueInner) -> Self {
    match v {
      LogValueInner::String(s) => Self::String(s.0),
      LogValueInner::Int(x) => Self::Int(x),
      LogValueInner::Uint(x) => Self::Uint(x),
      LogValueInner::Float(x) => Self::Float(x),
      LogValueInner::Bool(x) => Self::Bool(x),
      LogValueInner::Null => Self::Null,
      LogValueInner::Array(a) => Self::Array(a.0.into_iter().map(Into::into).collect()),
      LogValueInner::Object(o) => Self::Object(o.0),
    }
  }
}

impl<'de> Deserialize<'de> for LogValue {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let state = LoggerDecodeState::new();
    LogValueInner::deserialize(DepthWrap::new(deserializer, &state)).map(Into::into)
  }
}

#[derive(Default)]
struct BindingsInner(Bindings);
impl<'de> Deserialize<'de> for BindingsInner {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = BindingsInner;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded bindings map")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries: Vec<(String, LogValue)> = Vec::with_capacity(map.size_hint().unwrap_or(0).min(MAX_LOG_BINDINGS));
        let mut sorted_unique = true;
        while entries.len() < MAX_LOG_BINDINGS {
          let Some((k, v)) = map.next_entry::<BoundedKey, LogValueInner>()? else { break };
          if sorted_unique && entries.last().is_some_and(|(prev, _)| prev.as_str() >= k.0.as_str()) {
            sorted_unique = false;
          }
          entries.push((k.0, v.into()));
        }
        if entries.len() >= MAX_LOG_BINDINGS {
          let _ = map.next_key::<RejectExcess>()?;
        }
        if !sorted_unique && entries.len() >= 2 {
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
        Ok(BindingsInner(Bindings::from_flat(entries)))
      }
    }
    d.deserialize_map(V)
  }
}

impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let state = LoggerDecodeState::new();
    BindingsInner::deserialize(DepthWrap::new(deserializer, &state)).map(|b| b.0)
  }
}

type BoundedArgs = BoundedVec<LogValueInner, MAX_LOG_ARGS>;
type BoundedSpanNames = BoundedVec<BoundedName, MAX_SPAN_CHAIN_DEPTH>;
type BoundedFile = BoundedStr<String, MAX_LOG_FILE_BYTES>;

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
  bindings: BindingsInner,
  #[serde(default)]
  trace_id: Option<[u8; 16]>,
  #[serde(default)]
  span_id: Option<[u8; 8]>,
  #[serde(default)]
  parent_span_id: Option<[u8; 8]>,
  #[serde(default)]
  trace_flags: u8,
  #[serde(default)]
  span_name: Option<BoundedName>,
  #[serde(default)]
  span_names: Option<BoundedSpanNames>,
  #[serde(default)]
  tracestate: Option<TraceState>,
  #[serde(default)]
  file: Option<BoundedFile>,
  #[serde(default)]
  line: Option<u32>,
  #[serde(default)]
  thread_id: Option<u64>,
  #[serde(default)]
  thread_name: Option<BoundedName>,
}

impl From<MessageWireDe> for Message {
  fn from(mut w: MessageWireDe) -> Self {
    w.bindings.0.span_names = w.span_names.map(|v| v.0.into_iter().map(|s| s.0).collect::<Vec<_>>().into());
    w.bindings.0.thread_id = w.thread_id;
    w.bindings.0.thread_name = w.thread_name.map(|s| s.0);
    Self {
      sn: w.sn,
      ts: w.ts,
      name: w.name.0,
      kind: w.kind,
      level: w.level,
      args: w.args.0.into_iter().map(Into::into).collect(),
      bindings: w.bindings.0,
      trace_id: w.trace_id,
      span_id: w.span_id,
      parent_span_id: w.parent_span_id,
      trace_flags: w.trace_flags,
      span_name: w.span_name.map(|s| s.0),
      tracestate: w.tracestate.filter(|ts| !ts.is_empty()).map(Arc::new),
      file: w.file.map(|s| Cow::Owned(s.0)),
      line: w.line,
    }
  }
}

impl<'de> Deserialize<'de> for Message {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
      type Value = Message;
      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct MessageWire")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        let state = LoggerDecodeState::new();
        MessageWireDe::deserialize(de::value::SeqAccessDeserializer::new(DepthWrap::new(seq, &state))).map(Into::into)
      }
      fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let state = LoggerDecodeState::new();
        MessageWireDe::deserialize(de::value::MapAccessDeserializer::new(DepthWrap::new(map, &state))).map(Into::into)
      }
    }
    deserializer.deserialize_struct("MessageWire", MESSAGE_FIELDS, V)
  }
}
