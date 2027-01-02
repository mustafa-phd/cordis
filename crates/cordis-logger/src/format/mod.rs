#[cfg(feature = "json")]
mod json;
mod pretty;

use cordis_integrity::HEX_LOWER;
use cordis_integrity::ascii::DEC_DIGITS_LUT;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, encode_postcard_framed_into_bounded};
use serde::{Deserialize, Serialize};

use crate::level::LoggerLevel;
use crate::message::{LogValue, Message};
use crate::sink::ExporterConfig;

pub const DEFAULT_MAX_ENCODED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub(super) enum EncErr {
  MaxBytes,
  Depth,
}

#[cold]
pub(super) fn enc_err_msg(err: EncErr, max_bytes: usize) -> String {
  match err {
    EncErr::MaxBytes => format!("encoded record exceeds maximum of {max_bytes} bytes"),
    EncErr::Depth => format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}"),
  }
}

#[cold]
fn check_val_depth_nested(v: &LogValue, depth: usize) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => Err(EncErr::Depth),
    LogValue::Array(items) => items.iter().try_for_each(|x| check_val_depth_nested(x, depth + 1)),
    LogValue::Object(map) => map.values().try_for_each(|x| check_val_depth_nested(x, depth + 1)),
    _ => Ok(()),
  }
}

#[inline(always)]
pub(crate) fn check_val_depth(v: &LogValue) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) => check_val_depth_nested(v, 0),
    _ => Ok(()),
  }
}

#[cfg(feature = "json")]
#[cold]
pub(super) fn check_msg_depth(msg: &Message) -> Result<(), EncErr> {
  msg.args.iter().try_for_each(check_val_depth)?;
  msg.bindings.try_for_each_entry(|_, v| check_val_depth(v))
}

#[inline(always)]
pub(super) const fn check_cap(len: usize, add: usize, max_bytes: usize) -> Result<(), EncErr> {
  if len.saturating_add(add) <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
}

#[inline(always)]
pub(super) fn hex4(c: u16) -> [u8; 4] {
  [HEX_LOWER[((c >> 12) & 0xF) as usize], HEX_LOWER[((c >> 8) & 0xF) as usize], HEX_LOWER[((c >> 4) & 0xF) as usize], HEX_LOWER[(c & 0xF) as usize]]
}

#[inline(always)]
pub(super) fn utf8_width(b: u8) -> usize {
  if b < 0x80 { 1 } else { 1 + usize::from(b >= 0xC0) + usize::from(b >= 0xE0) + usize::from(b >= 0xF0) }
}

pub(super) const fn is_control_cp(cp: u32, line_sep: bool) -> bool {
  matches!(cp, 0x0080..=0x009F | 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069) || (line_sep && matches!(cp, 0x2028..=0x2029))
}

pub(super) fn match_utf8_control(bytes: &[u8], i: usize, line_sep: bool) -> Option<(u16, usize)> {
  let (cp, width) = match bytes[i] {
    0xC2 if i + 1 < bytes.len() => (u32::from(bytes[i + 1]), 2),
    0xD8 if i + 1 < bytes.len() => (0x0600 | u32::from(bytes[i + 1] & 0x3F), 2),
    0xE2 if i + 2 < bytes.len() => (0x2000 | (u32::from(bytes[i + 1] & 0x3F) << 6) | u32::from(bytes[i + 2] & 0x3F), 3),
    _ => return None,
  };
  is_control_cp(cp, line_sep).then_some((cp as u16, width))
}

pub(crate) fn format_ymd(days: i64) -> Option<[u8; 10]> {
  let (y, m, d) = cordis_integrity::civil_from_days(days);
  if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let (yh, yl, mi, di, l) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2, (m as usize) * 2, (d as usize) * 2, &DEC_DIGITS_LUT);
  Some([l[yh], l[yh + 1], l[yl], l[yl + 1], b'-', l[mi], l[mi + 1], b'-', l[di], l[di + 1]])
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum OutputFormat {
  #[default]
  Pretty,
  Json,
  Postcard,
}
impl OutputFormat {
  pub fn parse(raw: &str) -> Option<Self> {
    let s = raw.trim();
    [Self::Pretty, Self::Json, Self::Postcard].into_iter().find(|f| s.eq_ignore_ascii_case(f.as_str()))
  }
  pub const fn as_str(self) -> &'static str {
    ["pretty", "json", "postcard"][self as usize]
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum TimestampFormat {
  #[default]
  Iso8601,
  TimeOnly,
  EpochMs,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum JsonLevelFormat {
  #[default]
  Numeric,
  Lowercase,
  Uppercase,
}

macro_rules! reserved_json_keys {
  ($($k:literal),* $(,)?) => {
    [$(($k, concat!("json format key collides with reserved metadata key `", $k, "`"))),*]
  };
}

const RESERVED_JSON_KEY_ERRS: [(&str, &str); 12] = reserved_json_keys!(
  "span_name", "spans", "trace_id", "span_id", "parent_span_id", "trace_flags", "tracestate", "code.file.path", "code.line.number", "thread.id", "thread.name", "exception.stacktrace",
);

#[inline(always)]
pub(super) const fn const_bytes_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut i = 0;
  while i < a.len() {
    if a[i] != b[i] {
      return false;
    }
    i += 1;
  }
  true
}

const fn const_str_eq(a: &str, b: &str) -> bool {
  const_bytes_eq(a.as_bytes(), b.as_bytes())
}

macro_rules! dup_key_table {
  ($($a:literal),+ $(,)?) => { dup_key_table!(@rows [$($a),+] [$($a),+]) };
  (@rows [$($a:literal),+] $b:tt) => { [$(dup_key_table!(@row $a $b)),+] };
  (@row $a:literal [$($b:literal),+]) => { [$(concat!("duplicate json format key: `", $a, "` and `", $b, "`")),+] };
}

const DUP_JSON_KEY_ERRS: [[&str; 7]; 7] = dup_key_table!("sn_key", "timestamp_key", "name_key", "type_key", "level_key", "args_key", "bindings_key");

const fn dup_json_key_err(i: usize, j: usize) -> &'static str {
  if i < j && j < 7 { DUP_JSON_KEY_ERRS[i][j] } else { "duplicate json format key" }
}

macro_rules! const_setters {
  ($($fn_name:ident ($field:ident : $ty:ty)),* $(,)?) => {
    $(
      pub const fn $fn_name(mut self, $field: $ty) -> Self {
        self.$field = $field;
        self
      }
    )*
  };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonFormatOptions {
  pub sn_key: &'static str,
  pub timestamp_key: &'static str,
  pub name_key: &'static str,
  pub type_key: &'static str,
  pub level_key: &'static str,
  pub args_key: &'static str,
  pub bindings_key: Option<&'static str>,
  pub level_format: JsonLevelFormat,
  otlp: bool,
}
impl Default for JsonFormatOptions {
  fn default() -> Self {
    Self::CORDIS
  }
}
impl JsonFormatOptions {
  pub const CORDIS: Self = Self {
    sn_key: "sn",
    timestamp_key: "ts",
    name_key: "name",
    type_key: "type",
    level_key: "level",
    args_key: "args",
    bindings_key: Some("bindings"),
    level_format: JsonLevelFormat::Numeric,
    otlp: false,
  };
  pub const GCP: Self = Self {
    sn_key: "sn",
    timestamp_key: "timestamp",
    name_key: "name",
    type_key: "",
    level_key: "severity",
    args_key: "message",
    bindings_key: None,
    level_format: JsonLevelFormat::Uppercase,
    otlp: false,
  };
  pub const OTLP: Self = Self {
    sn_key: "",
    timestamp_key: "timeUnixNano",
    name_key: "",
    type_key: "",
    level_key: "severityNumber",
    args_key: "body",
    bindings_key: Some("attributes"),
    level_format: JsonLevelFormat::Numeric,
    otlp: true,
  };
  pub const fn is_otlp(&self) -> bool {
    self.otlp
  }
  const_setters!(
    with_sn_key(sn_key: &'static str),
    with_timestamp_key(timestamp_key: &'static str),
    with_name_key(name_key: &'static str),
    with_type_key(type_key: &'static str),
    with_level_key(level_key: &'static str),
    with_args_key(args_key: &'static str),
    with_bindings_key(bindings_key: Option<&'static str>),
    with_level_format(level_format: JsonLevelFormat),
  );
  pub const fn validate(&self) -> Result<(), &'static str> {
    if self.otlp {
      return Ok(());
    }
    let keys = [
      self.sn_key,
      self.timestamp_key,
      self.name_key,
      self.type_key,
      self.level_key,
      self.args_key,
      match self.bindings_key {
        Some(k) => k,
        None => "",
      },
    ];
    let mut i = 0;
    while i < keys.len() {
      let key = keys[i];
      if !key.is_empty() {
        let mut r = 0;
        while r < RESERVED_JSON_KEY_ERRS.len() {
          if const_str_eq(key, RESERVED_JSON_KEY_ERRS[r].0) {
            return Err(RESERVED_JSON_KEY_ERRS[r].1);
          }
          r += 1;
        }
        let mut j = i + 1;
        while j < keys.len() {
          if !keys[j].is_empty() && const_str_eq(key, keys[j]) {
            return Err(dup_json_key_err(i, j));
          }
          j += 1;
        }
      }
      i += 1;
    }
    Ok(())
  }
}

#[cfg(feature = "json")]
const EMPTY_CORE_SLOT: u8 = 0xFF;

#[cfg(feature = "json")]
#[inline(always)]
const fn hash_envelope_key(key: &str) -> usize {
  let b = key.as_bytes();
  let len = b.len();
  if len == 0 {
    return 0;
  }
  ((b[0] as usize) ^ ((b[len - 1] as usize) << 1) ^ (len << 2)) & 15
}

#[cfg(feature = "json")]
const fn build_core_slots(keys: [&'static str; 6]) -> [u8; 16] {
  let mut table = [EMPTY_CORE_SLOT; 16];
  let mut idx = 0;
  while idx < 6 {
    if !keys[idx].is_empty() {
      let mut slot = hash_envelope_key(keys[idx]);
      while table[slot] != EMPTY_CORE_SLOT {
        slot = (slot + 1) & 15;
      }
      table[slot] = idx as u8;
    }
    idx += 1;
  }
  table
}

#[cfg(feature = "json")]
const fn build_core_len_mask(keys: [&'static str; 6]) -> u32 {
  let mut mask = 0u32;
  let mut idx = 0;
  while idx < 6 {
    let len = keys[idx].len();
    if len > 0 {
      mask |= 1u32 << if len < 31 { len } else { 31 };
    }
    idx += 1;
  }
  mask
}

#[cfg(feature = "json")]
#[inline(always)]
fn fast_str_eq(a: &str, b: &str) -> bool {
  a.len() == b.len() && (std::ptr::eq(a.as_ptr(), b.as_ptr()) || a == b)
}

#[cfg(feature = "json")]
#[inline(always)]
fn json_keys_match(core: [&str; 6], bindings: Option<&str>, opts: &JsonFormatOptions) -> bool {
  fast_str_eq(core[0], opts.sn_key)
    && fast_str_eq(core[1], opts.timestamp_key)
    && fast_str_eq(core[2], opts.name_key)
    && fast_str_eq(core[3], opts.type_key)
    && fast_str_eq(core[4], opts.level_key)
    && fast_str_eq(core[5], opts.args_key)
    && match (bindings, opts.bindings_key) {
      (None, None) => true,
      (Some(x), Some(y)) => fast_str_eq(x, y),
      _ => false,
    }
}

#[cfg(feature = "json")]
#[inline(always)]
fn json_keys_eq(a: &JsonFormatOptions, b: &JsonFormatOptions) -> bool {
  json_keys_match(a.core_keys(), a.bindings_key, b)
}

#[cfg(feature = "json")]
#[derive(Clone, Copy)]
struct CachedJsonSchema {
  core: [&'static str; 6],
  bindings: Option<&'static str>,
  core_slots: [u8; 16],
  core_len_mask: u32,
}

#[cfg(feature = "json")]
impl CachedJsonSchema {
  #[inline(always)]
  fn matches(&self, opts: &JsonFormatOptions) -> bool {
    json_keys_match(self.core, self.bindings, opts)
  }
}

#[cfg(feature = "json")]
impl JsonFormatOptions {
  #[inline(always)]
  const fn core_keys(&self) -> [&'static str; 6] {
    [self.sn_key, self.timestamp_key, self.name_key, self.type_key, self.level_key, self.args_key]
  }
}

#[cfg(feature = "json")]
const CORDIS_CORE_SLOTS: ([u8; 16], u32) = (build_core_slots(JsonFormatOptions::CORDIS.core_keys()), build_core_len_mask(JsonFormatOptions::CORDIS.core_keys()));
#[cfg(feature = "json")]
const GCP_CORE_SLOTS: ([u8; 16], u32) = (build_core_slots(JsonFormatOptions::GCP.core_keys()), build_core_len_mask(JsonFormatOptions::GCP.core_keys()));

const _: () = {
  assert!(JsonFormatOptions::CORDIS.validate().is_ok());
  assert!(JsonFormatOptions::GCP.validate().is_ok());
  assert!(JsonFormatOptions::OTLP.validate().is_ok());
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatOptions {
  pub format: OutputFormat,
  pub timestamps: bool,
  pub timestamp_format: TimestampFormat,
  pub ansi: bool,
  pub span_list: bool,
  pub file: bool,
  pub line_number: bool,
  pub thread_ids: bool,
  pub thread_names: bool,
  pub stacktrace_level: LoggerLevel,
  pub json: JsonFormatOptions,
}
impl Default for FormatOptions {
  fn default() -> Self {
    Self {
      format: OutputFormat::Pretty,
      timestamps: false,
      timestamp_format: TimestampFormat::Iso8601,
      ansi: false,
      span_list: true,
      file: false,
      line_number: false,
      thread_ids: false,
      thread_names: false,
      stacktrace_level: LoggerLevel::Off,
      json: JsonFormatOptions::CORDIS,
    }
  }
}
impl FormatOptions {
  pub const fn from_config(cfg: &ExporterConfig) -> Self {
    Self {
      format: cfg.format,
      timestamps: cfg.timestamps,
      timestamp_format: cfg.timestamp_format,
      ansi: cfg.ansi,
      span_list: cfg.span_list,
      file: cfg.file,
      line_number: cfg.line_number,
      thread_ids: cfg.thread_ids,
      thread_names: cfg.thread_names,
      stacktrace_level: cfg.stacktrace_level,
      json: cfg.json,
    }
  }
  const_setters!(
    with_file(file: bool),
    with_line_number(line_number: bool),
    with_thread_ids(thread_ids: bool),
    with_thread_names(thread_names: bool),
    with_stacktrace_level(stacktrace_level: LoggerLevel),
    with_json_options(json: JsonFormatOptions),
  );
}

pub struct EncodeScratch {
  pub(super) buf: Vec<u8>,
  pub(super) max_bytes: usize,
  last_day: u64,
  last_day_valid: bool,
  last_sec_start: u64,
  last_ts: u64,
  pub(super) last_iso_ansi: [u8; 33],
  #[cfg(feature = "json")]
  json_cache: [Option<CachedJsonSchema>; 2],
  #[cfg(feature = "json")]
  json_cache_next: u8,
}
impl Default for EncodeScratch {
  fn default() -> Self {
    Self::EMPTY
  }
}
impl EncodeScratch {
  const EMPTY: Self = Self {
    buf: Vec::new(),
    max_bytes: DEFAULT_MAX_ENCODED_BYTES,
    last_day: u64::MAX,
    last_day_valid: false,
    last_sec_start: 0,
    last_ts: u64::MAX,
    last_iso_ansi: *b"\x1b[2m1970-01-01T00:00:00.000Z\x1b[0m ",
    #[cfg(feature = "json")]
    json_cache: [None, None],
    #[cfg(feature = "json")]
    json_cache_next: 0,
  };

  #[cfg(feature = "json")]
  #[inline(always)]
  fn resolve_json_core_slots(&mut self, opts: &JsonFormatOptions) -> Result<([u8; 16], u32), String> {
    if json_keys_eq(opts, &JsonFormatOptions::CORDIS) {
      return Ok(CORDIS_CORE_SLOTS);
    }
    if json_keys_eq(opts, &JsonFormatOptions::GCP) {
      return Ok(GCP_CORE_SLOTS);
    }
    if let Some(c) = &self.json_cache[0]
      && c.matches(opts)
    {
      return Ok((c.core_slots, c.core_len_mask));
    }
    if let Some(c) = &self.json_cache[1]
      && c.matches(opts)
    {
      return Ok((c.core_slots, c.core_len_mask));
    }
    self.resolve_json_core_slots_cold(opts)
  }

  #[cfg(feature = "json")]
  #[cold]
  #[inline(never)]
  fn resolve_json_core_slots_cold(&mut self, opts: &JsonFormatOptions) -> Result<([u8; 16], u32), String> {
    opts.validate().map_err(str::to_owned)?;
    let core = opts.core_keys();
    let core_slots = build_core_slots(core);
    let core_len_mask = build_core_len_mask(core);
    let idx = usize::from(self.json_cache_next & 1);
    self.json_cache[idx] = Some(CachedJsonSchema { core, bindings: opts.bindings_key, core_slots, core_len_mask });
    self.json_cache_next ^= 1;
    Ok((core_slots, core_len_mask))
  }

  pub(super) fn update_civil_ts(&mut self, ts: u64) -> bool {
    if self.last_ts != ts || ts == u64::MAX {
      let ms = match ts.checked_sub(self.last_sec_start) {
        Some(delta) if self.last_ts != u64::MAX && delta < 1_000 => delta as u32,
        _ => {
          let day = ts / 86_400_000;
          if day != self.last_day {
            self.last_day = day;
            self.last_day_valid = format_ymd(day as i64).inspect(|ymd| self.last_iso_ansi[4..14].copy_from_slice(ymd)).is_some();
          }
          let (day_ms, l) = ((ts % 86_400_000) as u32, &DEC_DIGITS_LUT);
          let (secs, ms) = (day_ms / 1_000, day_ms % 1_000);
          let (h, m, s) = ((secs / 3_600) as usize * 2, ((secs % 3_600) / 60) as usize * 2, (secs % 60) as usize * 2);
          self.last_iso_ansi[15..23].copy_from_slice(&[l[h], l[h + 1], b':', l[m], l[m + 1], b':', l[s], l[s + 1]]);
          self.last_sec_start = ts - u64::from(ms);
          ms
        }
      };
      let ms_lo = ((ms % 100) as usize) * 2;
      self.last_iso_ansi[24..27].copy_from_slice(&[b'0' + (ms / 100) as u8, DEC_DIGITS_LUT[ms_lo], DEC_DIGITS_LUT[ms_lo + 1]]);
      self.last_ts = ts;
    }
    self.last_day_valid
  }

  pub fn new(cap: usize) -> Self {
    Self::with_max_bytes(cap, DEFAULT_MAX_ENCODED_BYTES)
  }
  pub fn with_max_bytes(cap: usize, max_bytes: usize) -> Self {
    Self { buf: Vec::with_capacity(cap.min(max_bytes)), max_bytes, ..Self::EMPTY }
  }
  #[inline]
  pub const fn max_bytes(&self) -> usize {
    self.max_bytes
  }
  #[inline]
  pub fn capacity(&self) -> usize {
    self.buf.capacity()
  }
  #[inline]
  pub fn as_bytes(&self) -> &[u8] {
    &self.buf
  }
  pub fn maybe_shrink(&mut self, max_retain: usize) {
    if self.buf.capacity() > max_retain {
      self.buf.clear();
      self.buf.shrink_to(max_retain.min(4096));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn with_encoded_record<R>(opts: FormatOptions, msg: &Message, f: impl FnOnce(&[u8]) -> R) -> Result<R, String> {
  thread_local! {
    static ENCODE_SCRATCH: std::cell::RefCell<EncodeScratch> = const { std::cell::RefCell::new(EncodeScratch::EMPTY) };
  }
  let mut f = Some(f);
  if let Ok(Some(res)) = ENCODE_SCRATCH.try_with(|c| {
    c.try_borrow_mut().ok().map(|mut s| {
      let r = encode_record_into(opts, msg, &mut s).map(|()| f.take().map(|cb| cb(s.as_bytes())));
      s.maybe_shrink(64 * 1024);
      r
    })
  }) {
    return match res {
      Ok(Some(v)) => Ok(v),
      Ok(None) => Err("encode callback already consumed".into()),
      Err(e) => Err(e),
    };
  }
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch)?;
  match f.take() {
    Some(cb) => Ok(cb(scratch.as_bytes())),
    None => Err("encode callback already consumed".into()),
  }
}

pub fn encode_record_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  scratch.buf.clear();
  let max_bytes = scratch.max_bytes;
  match opts.format {
    OutputFormat::Pretty => pretty::encode_pretty_into(opts, msg, scratch),
    #[cfg(feature = "json")]
    OutputFormat::Json => json::encode_json_into(opts, msg, scratch),
    #[cfg(not(feature = "json"))]
    OutputFormat::Json => Err("json output format requires the `json` feature".into()),
    OutputFormat::Postcard => {
      check_cap(0, 4, max_bytes).map_err(|e| enc_err_msg(e, max_bytes))?;
      let wire = msg.prepare_postcard_wire(check_val_depth).map_err(|e| enc_err_msg(e, max_bytes))?;
      let out = &mut scratch.buf;
      out.reserve(132.min(max_bytes));
      encode_postcard_framed_into_bounded(&wire, out, max_bytes).map_err(|e| match e {
        PostcardDecodeError::PayloadTooLarge { .. } => enc_err_msg(EncErr::MaxBytes, max_bytes),
        other => other.to_string(),
      })
    }
  }
}

pub fn encode_record(opts: FormatOptions, msg: &Message) -> Result<Vec<u8>, String> {
  let mut scratch = EncodeScratch::new(256);
  encode_record_into(opts, msg, &mut scratch).map(|()| scratch.buf)
}
