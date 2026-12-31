#[cfg(feature = "json")]
mod json;
mod pretty;

use cordis_integrity::HEX_LOWER;
use cordis_integrity::ascii::DEC_DIGITS_LUT;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, encode_postcard_framed_into_bounded};
use serde::{Deserialize, Serialize};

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

const RESERVED_JSON_KEY_ERRS: [(&str, &str); 11] = [
  ("span_name", "json format key collides with reserved metadata key `span_name`"),
  ("spans", "json format key collides with reserved metadata key `spans`"),
  ("trace_id", "json format key collides with reserved metadata key `trace_id`"),
  ("span_id", "json format key collides with reserved metadata key `span_id`"),
  ("parent_span_id", "json format key collides with reserved metadata key `parent_span_id`"),
  ("trace_flags", "json format key collides with reserved metadata key `trace_flags`"),
  ("tracestate", "json format key collides with reserved metadata key `tracestate`"),
  ("code.file.path", "json format key collides with reserved metadata key `code.file.path`"),
  ("code.line.number", "json format key collides with reserved metadata key `code.line.number`"),
  ("thread.id", "json format key collides with reserved metadata key `thread.id`"),
  ("thread.name", "json format key collides with reserved metadata key `thread.name`"),
];

const fn const_str_eq(a: &str, b: &str) -> bool {
  let (a, b) = (a.as_bytes(), b.as_bytes());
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

const fn dup_json_key_err(i: usize, j: usize) -> &'static str {
  match (i, j) {
    (0, 1) => "duplicate json format key: `sn_key` and `timestamp_key`",
    (0, 2) => "duplicate json format key: `sn_key` and `name_key`",
    (0, 3) => "duplicate json format key: `sn_key` and `type_key`",
    (0, 4) => "duplicate json format key: `sn_key` and `level_key`",
    (0, 5) => "duplicate json format key: `sn_key` and `args_key`",
    (0, 6) => "duplicate json format key: `sn_key` and `bindings_key`",
    (1, 2) => "duplicate json format key: `timestamp_key` and `name_key`",
    (1, 3) => "duplicate json format key: `timestamp_key` and `type_key`",
    (1, 4) => "duplicate json format key: `timestamp_key` and `level_key`",
    (1, 5) => "duplicate json format key: `timestamp_key` and `args_key`",
    (1, 6) => "duplicate json format key: `timestamp_key` and `bindings_key`",
    (2, 3) => "duplicate json format key: `name_key` and `type_key`",
    (2, 4) => "duplicate json format key: `name_key` and `level_key`",
    (2, 5) => "duplicate json format key: `name_key` and `args_key`",
    (2, 6) => "duplicate json format key: `name_key` and `bindings_key`",
    (3, 4) => "duplicate json format key: `type_key` and `level_key`",
    (3, 5) => "duplicate json format key: `type_key` and `args_key`",
    (3, 6) => "duplicate json format key: `type_key` and `bindings_key`",
    (4, 5) => "duplicate json format key: `level_key` and `args_key`",
    (4, 6) => "duplicate json format key: `level_key` and `bindings_key`",
    (5, 6) => "duplicate json format key: `args_key` and `bindings_key`",
    _ => "duplicate json format key",
  }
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
}
impl Default for JsonFormatOptions {
  fn default() -> Self {
    Self::CORDIS
  }
}
impl JsonFormatOptions {
  pub const CORDIS: Self =
    Self { sn_key: "sn", timestamp_key: "ts", name_key: "name", type_key: "type", level_key: "level", args_key: "args", bindings_key: Some("bindings"), level_format: JsonLevelFormat::Numeric };
  pub const GCP: Self =
    Self { sn_key: "sn", timestamp_key: "timestamp", name_key: "name", type_key: "", level_key: "severity", args_key: "message", bindings_key: None, level_format: JsonLevelFormat::Uppercase };
  pub const fn with_sn_key(mut self, key: &'static str) -> Self {
    self.sn_key = key;
    self
  }
  pub const fn with_timestamp_key(mut self, key: &'static str) -> Self {
    self.timestamp_key = key;
    self
  }
  pub const fn with_name_key(mut self, key: &'static str) -> Self {
    self.name_key = key;
    self
  }
  pub const fn with_type_key(mut self, key: &'static str) -> Self {
    self.type_key = key;
    self
  }
  pub const fn with_level_key(mut self, key: &'static str) -> Self {
    self.level_key = key;
    self
  }
  pub const fn with_args_key(mut self, key: &'static str) -> Self {
    self.args_key = key;
    self
  }
  pub const fn with_bindings_key(mut self, key: Option<&'static str>) -> Self {
    self.bindings_key = key;
    self
  }
  pub const fn with_level_format(mut self, level_format: JsonLevelFormat) -> Self {
    self.level_format = level_format;
    self
  }
  pub const fn validate(&self) -> Result<(), &'static str> {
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

const _: () = {
  assert!(JsonFormatOptions::CORDIS.validate().is_ok());
  assert!(JsonFormatOptions::GCP.validate().is_ok());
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
      json: cfg.json,
    }
  }
  pub const fn with_file(mut self, file: bool) -> Self {
    self.file = file;
    self
  }
  pub const fn with_line_number(mut self, line_number: bool) -> Self {
    self.line_number = line_number;
    self
  }
  pub const fn with_thread_ids(mut self, thread_ids: bool) -> Self {
    self.thread_ids = thread_ids;
    self
  }
  pub const fn with_thread_names(mut self, thread_names: bool) -> Self {
    self.thread_names = thread_names;
    self
  }
  pub const fn with_json_options(mut self, json: JsonFormatOptions) -> Self {
    self.json = json;
    self
  }
}

pub struct EncodeScratch {
  pub(super) buf: Vec<u8>,
  pub(super) max_bytes: usize,
  last_day: u64,
  last_day_valid: bool,
  last_sec_start: u64,
  last_ts: u64,
  pub(super) last_iso_ansi: [u8; 33],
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
  };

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
