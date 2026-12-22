//! RFC 6265 byte-level HTTP cookie parsing, `Set-Cookie` serialization, and BLAKE3 signing.

use std::collections::HashMap;
use std::fmt;

use cordis_core::integrity::{Blake3Hash, blake3_derive_key, blake3_keyed_hash};
use serde::{Deserialize, Serialize};

const UNIX_EPOCH_HTTP_DATE: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
const COOKIE_KEY_DERIVATION_CONTEXT: &str = "cordis-server cookie-signer v1";

#[derive(Debug)]
pub enum CookieError {
    InvalidName,
    InvalidValue,
    InvalidAttribute(&'static str),
    SameSiteNoneRequiresSecure,
    InvalidSignature,
    EmptySecrets,
    Postcard(postcard::Error),
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => write!(f, "invalid cookie name"),
            Self::InvalidValue => write!(f, "invalid cookie value"),
            Self::InvalidAttribute(attr) => write!(f, "invalid cookie attribute: {attr}"),
            Self::SameSiteNoneRequiresSecure => {
                write!(f, "SameSite=None cookies require Secure=true")
            }
            Self::InvalidSignature => write!(f, "invalid cookie signature"),
            Self::EmptySecrets => write!(f, "cookie signer requires at least one non-empty secret"),
            Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
        }
    }
}

impl std::error::Error for CookieError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(err) => Some(err),
            _ => None,
        }
    }
}

impl From<postcard::Error> for CookieError {
    fn from(err: postcard::Error) -> Self {
        Self::Postcard(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl SameSite {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieOptions {
    pub path: Option<String>,
    pub domain: Option<String>,
    pub max_age: Option<i64>,
    pub expires: Option<String>,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<SameSite>,
    pub partitioned: bool,
}

impl Default for CookieOptions {
    fn default() -> Self {
        Self {
            path: Some("/".to_owned()),
            domain: None,
            max_age: None,
            expires: None,
            http_only: true,
            secure: false,
            same_site: Some(SameSite::Lax),
            partitioned: false,
        }
    }
}

impl CookieOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }
    pub fn without_path(mut self) -> Self {
        self.path = None;
        self
    }
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }
    pub fn with_max_age(mut self, seconds: i64) -> Self {
        self.max_age = Some(seconds);
        self
    }
    pub fn with_expires(mut self, expires: impl Into<String>) -> Self {
        self.expires = Some(expires.into());
        self
    }
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }
    pub fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = Some(same_site);
        self
    }
    pub fn without_same_site(mut self) -> Self {
        self.same_site = None;
        self
    }
    pub fn with_partitioned(mut self, partitioned: bool) -> Self {
        self.partitioned = partitioned;
        self
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[inline]
const fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

#[inline]
pub fn is_valid_cookie_name(name: &str) -> bool {
    crate::http_util::is_valid_http_token(name)
}

#[inline]
pub fn is_valid_cookie_value(value: &str) -> bool {
    let b = value.as_bytes();
    let inner = if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        &b[1..b.len() - 1]
    } else {
        b
    };
    inner.iter().copied().all(is_cookie_octet)
}

#[inline]
fn is_valid_attr_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b';')
}

pub(crate) fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
    for pair in header.as_bytes().split(|&b| b == b';') {
        if let Some(eq_pos) = pair.iter().position(|&b| b == b'=') {
            let name_bytes = trim_ascii_ows(&pair[..eq_pos]);
            if !name_bytes.is_empty()
                && let Ok(name) = std::str::from_utf8(name_bytes)
                && !out.contains_key(name)
            {
                let mut val = trim_ascii_ows(&pair[eq_pos + 1..]);
                if val.len() >= 2 && val[0] == b'"' && val[val.len() - 1] == b'"' {
                    val = &val[1..val.len() - 1];
                }
                if let Ok(val) = std::str::from_utf8(val) {
                    out.insert(name.to_owned(), val.to_owned());
                }
            }
        }
    }
}

pub fn parse_cookie_header(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    parse_cookie_header_into(header, &mut out);
    out
}

#[inline]
fn trim_ascii_ows(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first()
        && (first == b' ' || first == b'\t')
    {
        b = &b[1..];
    }
    while let Some(&last) = b.last()
        && (last == b' ' || last == b'\t')
    {
        b = &b[..b.len() - 1];
    }
    b
}

pub fn format_set_cookie(
    name: &str,
    value: &str,
    options: &CookieOptions,
) -> Result<String, CookieError> {
    if !is_valid_cookie_name(name) {
        return Err(CookieError::InvalidName);
    }
    if !is_valid_cookie_value(value) {
        return Err(CookieError::InvalidValue);
    }
    if options.same_site == Some(SameSite::None) && !options.secure {
        return Err(CookieError::SameSiteNoneRequiresSecure);
    }
    for (attr, val) in [
        ("Path", options.path.as_deref()),
        ("Domain", options.domain.as_deref()),
        ("Expires", options.expires.as_deref()),
    ] {
        if let Some(v) = val
            && !is_valid_attr_value(v)
        {
            return Err(CookieError::InvalidAttribute(attr));
        }
    }

    let mut out = String::with_capacity(name.len() + value.len() + 64);
    out.push_str(name);
    out.push('=');
    out.push_str(value);
    if let Some(max_age) = options.max_age {
        out.push_str(&format!("; Max-Age={max_age}"));
    }
    if let Some(ref domain) = options.domain {
        out.push_str("; Domain=");
        out.push_str(domain);
    }
    if let Some(ref path) = options.path {
        out.push_str("; Path=");
        out.push_str(path);
    }
    if let Some(ref expires) = options.expires {
        out.push_str("; Expires=");
        out.push_str(expires);
    }
    if options.http_only {
        out.push_str("; HttpOnly");
    }
    if options.secure {
        out.push_str("; Secure");
    }
    if options.partitioned {
        out.push_str("; Partitioned");
    }
    if let Some(same_site) = options.same_site {
        out.push_str("; SameSite=");
        out.push_str(same_site.as_str());
    }
    Ok(out)
}

pub fn format_clear_cookie(name: &str, options: &CookieOptions) -> Result<String, CookieError> {
    let mut clear_opts = options.clone();
    clear_opts.max_age = Some(0);
    clear_opts.expires = Some(UNIX_EPOCH_HTTP_DATE.to_owned());
    format_set_cookie(name, "", &clear_opts)
}

#[derive(Clone)]
pub struct CookieSigner {
    keys: Vec<Blake3Hash>,
}

impl fmt::Debug for CookieSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSigner")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl CookieSigner {
    pub fn new(secret: impl AsRef<[u8]>) -> Result<Self, CookieError> {
        Self::with_secrets([secret])
    }

    pub fn with_secrets<I, S>(secrets: I) -> Result<Self, CookieError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut keys = Vec::new();
        for secret in secrets {
            let bytes = secret.as_ref();
            if bytes.is_empty() {
                return Err(CookieError::EmptySecrets);
            }
            keys.push(blake3_derive_key(COOKIE_KEY_DERIVATION_CONTEXT, bytes));
        }
        if keys.is_empty() {
            return Err(CookieError::EmptySecrets);
        }
        Ok(Self { keys })
    }

    pub fn sign(&self, value: &str) -> String {
        let mac = blake3_keyed_hash(self.keys[0].as_bytes(), value.as_bytes());
        format!("{value}.{}", encode_base64url_32(mac.as_bytes()))
    }

    pub fn unsign<'a>(&self, signed: &'a str) -> Option<&'a str> {
        let (value, tag_str) = signed.rsplit_once('.')?;
        let expected = Blake3Hash::from_bytes(decode_base64url_32(tag_str)?);
        self.keys
            .iter()
            .any(|k| blake3_keyed_hash(k.as_bytes(), value.as_bytes()) == expected)
            .then_some(value)
    }

    pub fn verify<'a>(&self, signed: &'a str) -> Result<&'a str, CookieError> {
        self.unsign(signed).ok_or(CookieError::InvalidSignature)
    }
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64url_32(input: &[u8; 32]) -> String {
    let mut out = String::with_capacity(43);
    for chunk in input[..30].as_chunks::<3>().0 {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        for shift in [18, 12, 6, 0] {
            out.push(B64URL[((n >> shift) & 0x3F) as usize] as char);
        }
    }
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    for shift in [18, 12, 6] {
        out.push(B64URL[((n >> shift) & 0x3F) as usize] as char);
    }
    out
}

#[inline]
const fn decode_b64url_char(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url_32(input: &str) -> Option<[u8; 32]> {
    let b = input.as_bytes();
    if b.len() != 43 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in b[..40].as_chunks::<4>().0.iter().enumerate() {
        let n = (decode_b64url_char(chunk[0])? << 18)
            | (decode_b64url_char(chunk[1])? << 12)
            | (decode_b64url_char(chunk[2])? << 6)
            | decode_b64url_char(chunk[3])?;
        out[i * 3] = ((n >> 16) & 0xFF) as u8;
        out[i * 3 + 1] = ((n >> 8) & 0xFF) as u8;
        out[i * 3 + 2] = (n & 0xFF) as u8;
    }
    let c = decode_b64url_char(b[42])?;
    if (c & 0x03) != 0 {
        return None;
    }
    let n = (decode_b64url_char(b[40])? << 18) | (decode_b64url_char(b[41])? << 12) | (c << 6);
    out[30] = ((n >> 16) & 0xFF) as u8;
    out[31] = ((n >> 8) & 0xFF) as u8;
    Some(out)
}
