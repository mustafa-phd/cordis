use cordis_integrity::ascii::{fmt_i64, push_u64_bytes};
use cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH;
use cordis_integrity::encode_hex_lower_stack;

use super::{EncErr, EncodeScratch, FormatOptions, TimestampFormat, check_cap, enc_err_msg, hex4, is_control_cp, match_utf8_control, utf8_width};
use crate::message::{LogValue, Message};
use crate::service::level_allows;

const CHAR_CLASS: [u8; 256] = {
  let (mut t, mut i) = ([0u8; 256], 0);
  while i < 256 {
    t[i] = match i as u8 {
      0..=0x1F | b'"' | b'\\' | 0x7F => 2,
      b' ' | b'=' => 1,
      0xC2 | 0xD8 | 0xE2 => 12,
      0x80..=0xFF => 8,
      _ => 0,
    };
    i += 1;
  }
  t
};

#[inline(always)]
fn skip_clean(bytes: &[u8], i: &mut usize) {
  while *i < bytes.len() && (CHAR_CLASS[bytes[*i] as usize] & 10) == 0 {
    *i += 1;
  }
}

#[inline(always)]
fn push_u_escape_braced(out: &mut Vec<u8>, c: u16) {
  let h = hex4(c);
  out.extend_from_slice(&[b'\\', b'u', b'{', h[0], h[1], h[2], h[3], b'}']);
}

#[inline]
fn push_str(out: &mut Vec<u8>, input: &str, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  if bytes.is_empty() {
    check_cap(out.len(), 2, max_bytes)?;
    out.extend_from_slice(b"\"\"");
  } else {
    check_cap(out.len(), bytes.len(), max_bytes)?;
    let flags = bytes.iter().fold(0u8, |acc, &b| acc | CHAR_CLASS[b as usize]);
    if (flags & 10) != 0 {
      return push_escaped_slow(out, input, flags, max_bytes);
    } else if (flags & 1) != 0 {
      check_cap(out.len(), bytes.len().saturating_add(2), max_bytes)?;
      out.push(b'"');
      out.extend_from_slice(bytes);
      out.push(b'"');
    } else {
      out.extend_from_slice(bytes);
    }
  }
  Ok(())
}

#[inline(never)]
fn push_escaped_slow(out: &mut Vec<u8>, input: &str, flags: u8, max_bytes: usize) -> Result<(), EncErr> {
  let bytes = input.as_bytes();
  let mut hit = 0;
  skip_clean(bytes, &mut hit);
  let mut i = if (flags & 1) != 0 || bytes[hit] < 0x80 || match_utf8_control(bytes, hit, true).is_some() {
    hit
  } else if let Some(rel) = input[hit..].find(|c: char| c.is_whitespace() || matches!(c, '=' | '"' | '\\') || (c.is_control() && c != '\t') || is_control_cp(c as u32, true)) {
    hit + rel
  } else {
    out.extend_from_slice(bytes);
    return Ok(());
  };
  check_cap(out.len(), 1, max_bytes)?;
  out.push(b'"');
  let mut start = 0;
  while i < bytes.len() {
    if (CHAR_CLASS[bytes[i] as usize] & 10) == 0 {
      skip_clean(bytes, &mut i);
      if i >= bytes.len() {
        break;
      }
    }
    let (b, cls) = (bytes[i], CHAR_CLASS[bytes[i] as usize]);
    if (cls & 2) != 0 && b != b'\t' {
      check_cap(out.len(), (i - start).saturating_add(8), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        0x1B => out.extend_from_slice(b"\\x1b"),
        _ => push_u_escape_braced(out, u16::from(b)),
      }
      (i, start) = (i + 1, i + 1);
    } else if (cls & 4) != 0
      && let Some((cp, width)) = match_utf8_control(bytes, i, true)
    {
      check_cap(out.len(), (i - start).saturating_add(8), max_bytes)?;
      out.extend_from_slice(&bytes[start..i]);
      push_u_escape_braced(out, cp);
      (i, start) = (i + width, i + width);
    } else {
      i += utf8_width(b);
    }
  }
  check_cap(out.len(), (bytes.len() - start).saturating_add(1), max_bytes)?;
  out.extend_from_slice(&bytes[start..]);
  out.push(b'"');
  Ok(())
}

#[inline(always)]
fn write_val(out: &mut Vec<u8>, v: &LogValue, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::String(s) => return push_str(out, s, max_bytes),
    LogValue::Int(n) => out.extend_from_slice(fmt_i64(*n, &mut [0u8; 21])),
    LogValue::Uint(n) => push_u64_bytes(out, *n),
    LogValue::Float(f) => {
      let abs = f.abs();
      if f.is_finite() && (abs == 0.0 || (1e-3..1e12).contains(&abs)) {
        let q = (abs * 1000.0).round() as u64;
        if (q as f64) / 1000.0 == abs {
          if f.is_sign_negative() {
            out.push(b'-');
          }
          push_u64_bytes(out, q / 1000);
          let frac = (q % 1000) as usize;
          if frac != 0 {
            let d = [b'.', b'0' + (frac / 100) as u8, b'0' + ((frac / 10) % 10) as u8, b'0' + (frac % 10) as u8];
            out.extend_from_slice(
              &d[..if d[3] != b'0' {
                4
              } else if d[2] != b'0' {
                3
              } else {
                2
              }],
            );
          }
          return Ok(());
        }
      }
      let _ = if f.is_finite() && !(1e-4..1e15).contains(&abs) { std::io::Write::write_fmt(out, format_args!("{f:e}")) } else { std::io::Write::write_fmt(out, format_args!("{f}")) };
    }
    LogValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
    LogValue::Null => out.extend_from_slice(b"null"),
    _ => return write_val_nested(out, v, 0, max_bytes),
  }
  Ok(())
}

#[cold]
fn write_val_nested(out: &mut Vec<u8>, v: &LogValue, depth: usize, max_bytes: usize) -> Result<(), EncErr> {
  match v {
    LogValue::Array(_) | LogValue::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => return Err(EncErr::Depth),
    LogValue::Array(items) => {
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'[');
      items.iter().enumerate().try_for_each(|(i, x)| {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        write_val_nested(out, x, depth + 1, max_bytes)?;
        check_cap(out.len(), 0, max_bytes)
      })?;
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b']');
    }
    LogValue::Object(map) => {
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'{');
      map.iter().enumerate().try_for_each(|(i, (k, val))| {
        if i > 0 {
          out.extend_from_slice(b", ");
        }
        push_str(out, k, max_bytes)?;
        check_cap(out.len(), 1, max_bytes)?;
        out.push(b'=');
        write_val_nested(out, val, depth + 1, max_bytes)?;
        check_cap(out.len(), 0, max_bytes)
      })?;
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b'}');
    }
    _ => write_val(out, v, max_bytes)?,
  }
  Ok(())
}

#[inline(always)]
fn push_ts(scratch: &mut EncodeScratch, ts: u64, fmt: TimestampFormat, ansi: bool) {
  let iso_ok = !matches!(fmt, TimestampFormat::EpochMs) && scratch.update_civil_ts(ts);
  let out = &mut scratch.buf;
  if matches!(fmt, TimestampFormat::Iso8601) && iso_ok {
    return if ansi {
      out.extend_from_slice(&scratch.last_iso_ansi);
    } else {
      out.extend_from_slice(&scratch.last_iso_ansi[4..28]);
      out.push(b' ');
    };
  }
  if ansi {
    out.extend_from_slice(b"\x1b[2m");
  }
  if matches!(fmt, TimestampFormat::TimeOnly) {
    out.extend_from_slice(&scratch.last_iso_ansi[15..27]);
  } else {
    push_u64_bytes(out, ts);
  }
  out.extend_from_slice(if ansi { b"\x1b[0m " } else { b" " });
}

#[inline(always)]
fn write_text_body(out: &mut Vec<u8>, msg: &Message, opts: FormatOptions, max_bytes: usize) -> Result<(), EncErr> {
  (|| {
    for (i, arg) in msg.args.iter().enumerate() {
      if i > 0 {
        out.push(b' ');
      }
      write_val(out, arg, max_bytes)?;
      if out.len() > max_bytes {
        return Err(EncErr::MaxBytes);
      }
    }
    msg.bindings.try_for_each_entry(|k, v| {
      out.push(b' ');
      push_str(out, k, max_bytes)?;
      out.push(b'=');
      write_val(out, v, max_bytes)?;
      if out.len() <= max_bytes { Ok(()) } else { Err(EncErr::MaxBytes) }
    })?;
    if opts.thread_ids
      && let Some(tid) = msg.thread_id()
    {
      check_cap(out.len(), 11, max_bytes)?;
      out.extend_from_slice(b" thread_id=");
      push_u64_bytes(out, tid);
      check_cap(out.len(), 0, max_bytes)?;
    }
    if opts.thread_names
      && let Some(tn) = msg.thread_name()
    {
      check_cap(out.len(), 13, max_bytes)?;
      out.extend_from_slice(b" thread_name=");
      push_str(out, tn, max_bytes)?;
    }
    if let Some(ctx) = msg.valid_span_context() {
      if let Some(sn) = msg.span_name.as_deref() {
        out.extend_from_slice(b" span_name=");
        push_str(out, sn, max_bytes)?;
      }
      let tid = encode_hex_lower_stack::<16, 32>(&ctx.trace_id());
      let sid = encode_hex_lower_stack::<8, 16>(&ctx.span_id());
      out.extend_from_slice(b" trace_id=");
      out.extend_from_slice(&tid);
      out.extend_from_slice(b" span_id=");
      out.extend_from_slice(&sid);
      if let Some(pid) = ctx.parent_span_id() {
        let phex = encode_hex_lower_stack::<8, 16>(&pid);
        out.extend_from_slice(b" parent_span_id=");
        out.extend_from_slice(&phex);
      }
      if opts.span_list {
        let spans = msg.span_names();
        if !spans.is_empty() {
          check_cap(out.len(), 8, max_bytes)?;
          out.extend_from_slice(b" spans=[");
          for (i, s) in spans.iter().enumerate() {
            if i > 0 {
              check_cap(out.len(), 2, max_bytes)?;
              out.extend_from_slice(b", ");
            }
            push_str(out, s, max_bytes)?;
          }
          check_cap(out.len(), 1, max_bytes)?;
          out.push(b']');
        }
      }
    }
    if level_allows(opts.stacktrace_level.as_u8(), msg.level)
      && let Some(st) = msg.stacktrace()
    {
      check_cap(out.len(), 12, max_bytes)?;
      out.extend_from_slice(b" stacktrace=");
      push_str(out, st, max_bytes)?;
    }
    out.push(b'\n');
    check_cap(out.len(), 0, max_bytes)
  })()
  .inspect_err(|_| out.clear())
}

pub(super) fn encode_pretty_into(opts: FormatOptions, msg: &Message, scratch: &mut EncodeScratch) -> Result<(), String> {
  const ANSI: [&[u8]; 5] = [b"\x1b[1;31m[E]\x1b[0m ", b"\x1b[33m[W]\x1b[0m ", b"\x1b[32m[I]\x1b[0m ", b"\x1b[36m[D]\x1b[0m ", b"\x1b[90m[T]\x1b[0m "];
  const PLAIN: [&[u8]; 5] = [b"[E] ", b"[W] ", b"[I] ", b"[D] ", b"[T] "];
  let max_bytes = scratch.max_bytes;
  if opts.timestamps {
    push_ts(scratch, msg.ts, opts.timestamp_format, opts.ansi);
  }
  let out = &mut scratch.buf;
  out.extend_from_slice((if opts.ansi { ANSI } else { PLAIN })[msg.kind as usize]);
  push_str(out, &msg.name, max_bytes)
    .and_then(|()| {
      let file = opts.file.then_some(msg.file.as_deref()).flatten();
      let line = opts.line_number.then_some(msg.line).flatten();
      if file.is_some() || line.is_some() {
        check_cap(out.len(), 1, max_bytes)?;
        out.push(b' ');
        if let Some(f) = file {
          push_str(out, f, max_bytes)?;
        }
        if let Some(l) = line {
          if file.is_some() {
            check_cap(out.len(), 1, max_bytes)?;
            out.push(b':');
          }
          push_u64_bytes(out, u64::from(l));
          check_cap(out.len(), 0, max_bytes)?;
        }
      }
      check_cap(out.len(), 1, max_bytes)?;
      out.push(b' ');
      write_text_body(out, msg, opts, max_bytes)
    })
    .inspect_err(|_| out.clear())
    .map_err(|e| enc_err_msg(e, max_bytes))
}
