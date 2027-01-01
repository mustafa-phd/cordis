use bytes::Bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Charset {
  Utf8,
  Windows1252,
  Iso8859_15,
  Iso8859_2,
  Windows1251,
  Utf16Le,
  Utf16Be,
}

const CP1252_80_9F: [u16; 32] = [
  0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
  0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

const ISO8859_2_A0_FF: [u16; 96] = [
  0x00A0, 0x0104, 0x02D8, 0x0141, 0x00A4, 0x013D, 0x015A, 0x00A7, 0x00A8, 0x0160, 0x015E, 0x0164, 0x0179, 0x00AD, 0x017D, 0x017B, 0x00B0, 0x0105, 0x02DB, 0x0142, 0x00B4, 0x013E, 0x015B, 0x02C7,
  0x00B8, 0x0161, 0x015F, 0x0165, 0x017A, 0x02DD, 0x017E, 0x017C, 0x0154, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0139, 0x0106, 0x00C7, 0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E,
  0x0110, 0x0143, 0x0147, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x00D7, 0x0158, 0x016E, 0x00DA, 0x0170, 0x00DC, 0x00DD, 0x0162, 0x00DF, 0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7,
  0x010D, 0x00E9, 0x0119, 0x00EB, 0x011B, 0x00ED, 0x00EE, 0x010F, 0x0111, 0x0144, 0x0148, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x00F7, 0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9,
];

const CP1251_80_FF: [u16; 128] = [
  0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F, 0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
  0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F, 0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
  0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457, 0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
  0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
  0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
  0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
];

fn extract_charset_label(content_type: &str) -> Option<&str> {
  let (_, params) = content_type.split_once(';')?;
  for param in params.split(';') {
    let param = param.trim();
    let Some((k, v)) = param.split_once('=') else { continue };
    if !k.trim().eq_ignore_ascii_case("charset") {
      continue;
    }
    let v = v.trim();
    let unquoted = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))).unwrap_or(v).trim();
    if !unquoted.is_empty() {
      return Some(unquoted);
    }
  }
  None
}

fn parse_charset_label(label: &str) -> Charset {
  let mut buf = [0u8; 32];
  let raw = label.trim().as_bytes();
  if raw.len() > buf.len() {
    return Charset::Utf8;
  }
  for (dst, &b) in buf.iter_mut().zip(raw) {
    *dst = b.to_ascii_lowercase();
  }
  match &buf[..raw.len()] {
    b"utf-8" | b"utf8" | b"unicode-1-1-utf-8" | b"unicode11utf8" | b"unicode20utf8" | b"x-unicode20utf8" | b"us-ascii" | b"ascii" => Charset::Utf8,
    b"windows-1252" | b"cp1252" | b"x-cp1252" | b"iso-8859-1" | b"iso8859-1" | b"iso88591" | b"iso_8859-1" | b"iso_8859-1:1987" | b"latin1" | b"l1" | b"csisolatin1" | b"ibm819" | b"cp819"
    | b"ansi_x3.4-1968" | b"iso-ir-100" => Charset::Windows1252,
    b"iso-8859-15" | b"iso8859-15" | b"iso885915" | b"iso_8859-15" | b"csisolatin9" | b"l9" | b"latin9" => Charset::Iso8859_15,
    b"iso-8859-2" | b"iso8859-2" | b"iso88592" | b"iso_8859-2" | b"iso_8859-2:1987" | b"latin2" | b"l2" | b"csisolatin2" | b"iso-ir-101" => Charset::Iso8859_2,
    b"windows-1251" | b"cp1251" | b"x-cp1251" | b"cp-1251" => Charset::Windows1251,
    b"utf-16le" | b"utf-16" | b"ucs-2" | b"unicode" | b"unicodefeff" | b"csunicode" => Charset::Utf16Le,
    b"utf-16be" | b"unicodefffe" => Charset::Utf16Be,
    _ => Charset::Utf8,
  }
}

fn decode_utf8_bytes(bytes: Bytes) -> String {
  String::from_utf8(bytes.into()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn decode_single_byte(bytes: Bytes, map_high: impl Fn(u8) -> char) -> String {
  if bytes.is_ascii() {
    return decode_utf8_bytes(bytes);
  }
  let mut out = String::with_capacity(bytes.len());
  for &b in bytes.as_ref() {
    out.push(if b < 0x80 { b as char } else { map_high(b) });
  }
  out
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> String {
  let (pairs, rem) = bytes.as_chunks::<2>();
  let units = pairs.iter().map(|&c| if big_endian { u16::from_be_bytes(c) } else { u16::from_le_bytes(c) });
  let mut out = String::with_capacity(bytes.len() / 2);
  for decoded in char::decode_utf16(units) {
    out.push(decoded.unwrap_or('\u{FFFD}'));
  }
  if !rem.is_empty() {
    out.push('\u{FFFD}');
  }
  out
}

#[inline]
fn map_cp1252(b: u8) -> char {
  let cp = if b < 0xA0 { u32::from(CP1252_80_9F[(b - 0x80) as usize]) } else { u32::from(b) };
  char::from_u32(cp).unwrap_or('\u{FFFD}')
}

#[inline]
fn map_iso8859_15(b: u8) -> char {
  match b {
    0xA4 => '\u{20AC}',
    0xA6 => '\u{0160}',
    0xA8 => '\u{0161}',
    0xB4 => '\u{017D}',
    0xB8 => '\u{017E}',
    0xBC => '\u{0152}',
    0xBD => '\u{0153}',
    0xBE => '\u{0178}',
    _ => char::from(b),
  }
}

#[inline]
fn map_iso8859_2(b: u8) -> char {
  let cp = if b < 0xA0 { u32::from(b) } else { u32::from(ISO8859_2_A0_FF[(b - 0xA0) as usize]) };
  char::from_u32(cp).unwrap_or('\u{FFFD}')
}

#[inline]
fn map_cp1251(b: u8) -> char {
  char::from_u32(u32::from(CP1251_80_FF[(b - 0x80) as usize])).unwrap_or('\u{FFFD}')
}

pub(super) fn decode_response_text(bytes: Bytes, content_type: Option<&str>) -> String {
  if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
    return decode_utf8_bytes(bytes.slice(3..));
  }
  if bytes.starts_with(&[0xFF, 0xFE]) {
    return decode_utf16(&bytes[2..], false);
  }
  if bytes.starts_with(&[0xFE, 0xFF]) {
    return decode_utf16(&bytes[2..], true);
  }
  let charset = content_type.and_then(extract_charset_label).map_or(Charset::Utf8, parse_charset_label);
  match charset {
    Charset::Utf8 => decode_utf8_bytes(bytes),
    Charset::Windows1252 => decode_single_byte(bytes, map_cp1252),
    Charset::Iso8859_15 => decode_single_byte(bytes, map_iso8859_15),
    Charset::Iso8859_2 => decode_single_byte(bytes, map_iso8859_2),
    Charset::Windows1251 => decode_single_byte(bytes, map_cp1251),
    Charset::Utf16Le => decode_utf16(&bytes, false),
    Charset::Utf16Be => decode_utf16(&bytes, true),
  }
}
