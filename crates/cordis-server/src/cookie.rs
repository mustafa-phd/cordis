//! RFC 6265 byte-level HTTP cookie parsing, `Set-Cookie` serialization, and BLAKE3 signing.
//!
//! Features:
//! - Zero `regex` and zero `unsafe` code (`#![forbid(unsafe_code)]`)
//! - Full `wasm32-unknown-unknown` compatibility and `postcard` serialization for [`CookieOptions`] and [`SameSite`]
//! - Strict validation rejecting invalid cookie names, control characters, CR/LF injection bytes, and `SameSite=None` without `Secure`
//! - Keyed BLAKE3 signing ([`CookieSigner`]) with ordered multi-secret rotation and constant-time tag verification

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

const UNIX_EPOCH_HTTP_DATE: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
const COOKIE_KEY_DERIVATION_CONTEXT: &str = "cordis-server cookie-signer v1";

/// Errors returned when validating, formatting, signing, or verifying HTTP cookies.
#[derive(Debug)]
pub enum CookieError {
    /// Cookie name is empty or contains non-token bytes (RFC 7230 / RFC 6265).
    InvalidName,
    /// Cookie value contains forbidden control characters, whitespace, quotes, or delimiters.
    InvalidValue,
    /// A cookie attribute (`Path`, `Domain`, `Expires`) contains control characters, CR/LF, or `;`.
    InvalidAttribute(&'static str),
    /// `SameSite=None` requires `Secure` to be `true`.
    SameSiteNoneRequiresSecure,
    /// Cookie signature is missing, malformed, or failed verification against all configured secrets.
    InvalidSignature,
    /// [`CookieSigner`] was constructed with no secrets or an empty secret.
    EmptySecrets,
    /// Binary `postcard` serialization or deserialization error.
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

/// RFC 6265bis `SameSite` attribute policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    /// `SameSite=Strict`
    Strict,
    /// `SameSite=Lax`
    Lax,
    /// `SameSite=None` (requires `secure: true`)
    None,
}

impl SameSite {
    /// Returns the canonical `Set-Cookie` attribute value.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// Typed `Set-Cookie` attribute options, serializable via `postcard`.
///
/// Defaults to secure session-friendly settings:
/// - `http_only: true`
/// - `same_site: Some(SameSite::Lax)`
/// - `path: Some("/")`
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
    /// Creates [`CookieOptions`] with secure defaults (`HttpOnly`, `SameSite=Lax`, `Path=/`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `Path` attribute.
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Clears the `Path` attribute.
    pub fn without_path(mut self) -> Self {
        self.path = None;
        self
    }

    /// Sets the `Domain` attribute.
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Sets the `Max-Age` attribute in seconds.
    pub fn with_max_age(mut self, seconds: i64) -> Self {
        self.max_age = Some(seconds);
        self
    }

    /// Sets the `Expires` attribute (IMF-fixdate HTTP date string).
    pub fn with_expires(mut self, expires: impl Into<String>) -> Self {
        self.expires = Some(expires.into());
        self
    }

    /// Sets the `HttpOnly` flag.
    pub fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    /// Sets the `Secure` flag.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Sets the `SameSite` attribute.
    pub fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = Some(same_site);
        self
    }

    /// Omits the `SameSite` attribute.
    pub fn without_same_site(mut self) -> Self {
        self.same_site = None;
        self
    }

    /// Sets the CHIPS `Partitioned` flag.
    pub fn with_partitioned(mut self, partitioned: bool) -> Self {
        self.partitioned = partitioned;
        self
    }

    /// Serializes these options to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes [`CookieOptions`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Returns `true` if `b` is an RFC 7230 `tchar` allowed in a cookie name.
#[inline]
const fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

/// Returns `true` if `b` is an RFC 6265 `cookie-octet`.
#[inline]
const fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// Validates an RFC 6265 cookie name (non-empty HTTP token).
#[inline]
pub fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_tchar)
}

/// Validates an RFC 6265 cookie value (either unquoted `cookie-octet`s or `"..."` quoted `cookie-octet`s).
#[inline]
pub fn is_valid_cookie_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let inner = if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        &bytes[1..bytes.len() - 1]
    } else {
        bytes
    };
    inner.iter().copied().all(is_cookie_octet)
}

/// Validates an RFC 6265 `extension-av` / attribute value (printable ASCII excluding `;` and CTLs).
#[inline]
fn is_valid_attr_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b';')
}

/// Parses a raw RFC 6265 `Cookie` header value into `out` without using regular expressions.
///
/// Follows RFC 6265 §4.2.1 and `@fastify/cookie` semantics:
/// - Splits pairs on `;`
/// - Trims surrounding ASCII whitespace (` ` and `\t`) on names and values
/// - Unwraps a single matching pair of double quotes around values
/// - Preserves the first occurrence when duplicate cookie names appear
pub(crate) fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
    let bytes = header.as_bytes();
    let mut start = 0usize;

    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b';' {
            end += 1;
        }

        let pair = &bytes[start..end];
        if let Some(eq_pos) = pair.iter().position(|&b| b == b'=') {
            let name_bytes = trim_ascii_ows(&pair[..eq_pos]);
            if !name_bytes.is_empty()
                && let Ok(name) = std::str::from_utf8(name_bytes)
                && !out.contains_key(name)
            {
                let mut val_bytes = trim_ascii_ows(&pair[eq_pos + 1..]);
                if val_bytes.len() >= 2
                    && val_bytes[0] == b'"'
                    && val_bytes[val_bytes.len() - 1] == b'"'
                {
                    val_bytes = &val_bytes[1..val_bytes.len() - 1];
                }
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    out.insert(name.to_owned(), val.to_owned());
                }
            }
        }

        start = end.saturating_add(1);
    }
}

/// Parses an RFC 6265 `Cookie` header value into a `HashMap<String, String>`.
pub fn parse_cookie_header(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    parse_cookie_header_into(header, &mut out);
    out
}

#[inline]
fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Validates and serializes a `Set-Cookie` header value according to RFC 6265.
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
    if let Some(ref path) = options.path
        && !is_valid_attr_value(path)
    {
        return Err(CookieError::InvalidAttribute("Path"));
    }
    if let Some(ref domain) = options.domain
        && !is_valid_attr_value(domain)
    {
        return Err(CookieError::InvalidAttribute("Domain"));
    }
    if let Some(ref expires) = options.expires
        && !is_valid_attr_value(expires)
    {
        return Err(CookieError::InvalidAttribute("Expires"));
    }

    let mut out = String::with_capacity(name.len() + value.len() + 64);
    out.push_str(name);
    out.push('=');
    out.push_str(value);

    if let Some(max_age) = options.max_age {
        out.push_str("; Max-Age=");
        out.push_str(&max_age.to_string());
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

/// Formats a `Set-Cookie` header that clears `name` by setting `Max-Age=0` and
/// `Expires=Thu, 01 Jan 1970 00:00:00 GMT` while preserving matching scope attributes.
pub fn format_clear_cookie(name: &str, options: &CookieOptions) -> Result<String, CookieError> {
    let mut clear_opts = options.clone();
    clear_opts.max_age = Some(0);
    clear_opts.expires = Some(UNIX_EPOCH_HTTP_DATE.to_owned());
    format_set_cookie(name, "", &clear_opts)
}

/// Keyed BLAKE3 cookie signer supporting ordered multi-secret key rotation
/// and constant-time MAC verification.
#[derive(Clone)]
pub struct CookieSigner {
    keys: Vec<[u8; 32]>,
}

impl fmt::Debug for CookieSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSigner")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl CookieSigner {
    /// Creates a [`CookieSigner`] from a single secret.
    pub fn new(secret: impl AsRef<[u8]>) -> Result<Self, CookieError> {
        Self::with_secrets([secret])
    }

    /// Creates a [`CookieSigner`] from an ordered list of secrets.
    ///
    /// The first secret signs new cookies; all secrets are tried in order when verifying
    /// incoming cookies to support zero-downtime secret rotation.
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
            keys.push(blake3::derive_key(COOKIE_KEY_DERIVATION_CONTEXT, bytes));
        }
        if keys.is_empty() {
            return Err(CookieError::EmptySecrets);
        }
        Ok(Self { keys })
    }

    /// Signs `value` with the primary (first) secret, returning `<value>.<base64url-tag>`.
    pub fn sign(&self, value: &str) -> String {
        let mac = blake3::keyed_hash(&self.keys[0], value.as_bytes());
        let tag = encode_base64url_32(mac.as_bytes());
        let mut out = String::with_capacity(value.len() + 1 + tag.len());
        out.push_str(value);
        out.push('.');
        out.push_str(&tag);
        out
    }

    /// Verifies a signed cookie value against all configured secrets in order using
    /// constant-time tag comparison, returning the original payload on success.
    pub fn unsign<'a>(&self, signed: &'a str) -> Option<&'a str> {
        let dot = signed.rfind('.')?;
        let value = &signed[..dot];
        let tag_str = &signed[dot + 1..];
        let decoded = decode_base64url_32(tag_str)?;
        let expected = blake3::Hash::from(decoded);

        for key in &self.keys {
            let computed = blake3::keyed_hash(key, value.as_bytes());
            // `blake3::Hash::eq` performs constant-time comparison.
            if computed == expected {
                return Some(value);
            }
        }
        None
    }

    /// Verifies a signed cookie value, returning [`CookieError::InvalidSignature`] on failure.
    pub fn verify<'a>(&self, signed: &'a str) -> Result<&'a str, CookieError> {
        self.unsign(signed).ok_or(CookieError::InvalidSignature)
    }
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes a 32-byte digest into an unpadded 43-character URL-safe base64 string.
fn encode_base64url_32(input: &[u8; 32]) -> String {
    let mut out = String::with_capacity(43);
    let mut i = 0usize;
    while i < 30 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3F) as usize] as char);
        i += 3;
    }
    // Final 2 bytes -> 3 base64url chars (no padding)
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out.push(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
    out.push(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
    out.push(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
    out
}

#[inline]
const fn decode_b64url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes an unpadded 43-character URL-safe base64 string into a 32-byte digest.
fn decode_base64url_32(input: &str) -> Option<[u8; 32]> {
    let bytes = input.as_bytes();
    if bytes.len() != 43 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while out_idx < 30 {
        let a = decode_b64url_char(bytes[in_idx])? as u32;
        let b = decode_b64url_char(bytes[in_idx + 1])? as u32;
        let c = decode_b64url_char(bytes[in_idx + 2])? as u32;
        let d = decode_b64url_char(bytes[in_idx + 3])? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out[out_idx] = ((n >> 16) & 0xFF) as u8;
        out[out_idx + 1] = ((n >> 8) & 0xFF) as u8;
        out[out_idx + 2] = (n & 0xFF) as u8;
        in_idx += 4;
        out_idx += 3;
    }
    // Final 3 chars -> 2 bytes; trailing 2 bits must be zero for canonical encoding.
    let a = decode_b64url_char(bytes[40])? as u32;
    let b = decode_b64url_char(bytes[41])? as u32;
    let c = decode_b64url_char(bytes[42])? as u32;
    if (c & 0x03) != 0 {
        return None;
    }
    let n = (a << 18) | (b << 12) | (c << 6);
    out[30] = ((n >> 16) & 0xFF) as u8;
    out[31] = ((n >> 8) & 0xFF) as u8;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc6265_multi_pair_and_quoted_cookies() {
        let parsed = parse_cookie_header(
            "session=abc123; theme=\"dark\"; empty=; spaced = \"val=with=eq\" ; session=ignored_dup",
        );
        assert_eq!(parsed.get("session").map(String::as_str), Some("abc123"));
        assert_eq!(parsed.get("theme").map(String::as_str), Some("dark"));
        assert_eq!(parsed.get("empty").map(String::as_str), Some(""));
        assert_eq!(
            parsed.get("spaced").map(String::as_str),
            Some("val=with=eq")
        );
        assert_eq!(parsed.len(), 4);
    }

    #[test]
    fn cookie_options_defaults_and_postcard_roundtrip() {
        let default_opts = CookieOptions::default();
        assert!(default_opts.http_only);
        assert!(!default_opts.secure);
        assert_eq!(default_opts.same_site, Some(SameSite::Lax));
        assert_eq!(default_opts.path.as_deref(), Some("/"));
        assert!(!default_opts.partitioned);

        let custom = CookieOptions::new()
            .with_path("/api")
            .with_domain("example.com")
            .with_max_age(3600)
            .with_expires("Wed, 21 Oct 2026 07:28:00 GMT")
            .with_http_only(true)
            .with_secure(true)
            .with_same_site(SameSite::None)
            .with_partitioned(true);

        let bytes = custom.to_postcard().unwrap();
        let decoded = CookieOptions::from_postcard(&bytes).unwrap();
        assert_eq!(decoded, custom);
    }

    #[test]
    fn formats_set_cookie_and_clear_cookie() {
        let header = format_set_cookie("sid", "xyz", &CookieOptions::default()).unwrap();
        assert_eq!(header, "sid=xyz; Path=/; HttpOnly; SameSite=Lax");

        let cleared = format_clear_cookie(
            "sid",
            &CookieOptions::new()
                .with_path("/app")
                .with_domain("example.com")
                .with_secure(true),
        )
        .unwrap();
        assert_eq!(
            cleared,
            "sid=; Max-Age=0; Domain=example.com; Path=/app; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax"
        );
    }

    #[test]
    fn rejects_invalid_names_crlf_and_samesite_none_without_secure() {
        assert!(matches!(
            format_set_cookie("", "v", &CookieOptions::default()),
            Err(CookieError::InvalidName)
        ));
        assert!(matches!(
            format_set_cookie("bad name", "v", &CookieOptions::default()),
            Err(CookieError::InvalidName)
        ));
        assert!(matches!(
            format_set_cookie("bad\r\nname", "v", &CookieOptions::default()),
            Err(CookieError::InvalidName)
        ));
        assert!(matches!(
            format_set_cookie("sid", "val\r\nX-Injected: 1", &CookieOptions::default()),
            Err(CookieError::InvalidValue)
        ));
        assert!(matches!(
            format_set_cookie("sid", "val; Evil=1", &CookieOptions::default()),
            Err(CookieError::InvalidValue)
        ));
        assert!(matches!(
            format_set_cookie(
                "sid",
                "ok",
                &CookieOptions::default().with_path("/ok\r\nSet-Cookie: evil=1")
            ),
            Err(CookieError::InvalidAttribute("Path"))
        ));
        assert!(matches!(
            format_set_cookie(
                "sid",
                "ok",
                &CookieOptions::default().with_domain("a.com; Secure")
            ),
            Err(CookieError::InvalidAttribute("Domain"))
        ));
        assert!(matches!(
            format_set_cookie(
                "sid",
                "ok",
                &CookieOptions::default().with_same_site(SameSite::None)
            ),
            Err(CookieError::SameSiteNoneRequiresSecure)
        ));

        let valid_none = format_set_cookie(
            "sid",
            "ok",
            &CookieOptions::default()
                .with_same_site(SameSite::None)
                .with_secure(true),
        )
        .unwrap();
        assert!(valid_none.contains("Secure"));
        assert!(valid_none.contains("SameSite=None"));
    }

    #[test]
    fn signer_supports_multi_secret_rotation_and_rejects_tampering() {
        assert!(matches!(
            CookieSigner::new(""),
            Err(CookieError::EmptySecrets)
        ));
        assert!(matches!(
            CookieSigner::with_secrets::<_, &str>([]),
            Err(CookieError::EmptySecrets)
        ));

        let old_signer = CookieSigner::new("secret-v1").unwrap();
        let old_cookie = old_signer.sign("user.42");
        assert_eq!(old_signer.unsign(&old_cookie), Some("user.42"));

        // Rotate to secret-v2 while keeping secret-v1 as fallback.
        let rotated = CookieSigner::with_secrets(["secret-v2", "secret-v1"]).unwrap();
        assert_eq!(rotated.unsign(&old_cookie), Some("user.42"));

        let new_cookie = rotated.sign("user.42");
        assert_ne!(new_cookie, old_cookie);
        assert_eq!(rotated.unsign(&new_cookie), Some("user.42"));
        assert_eq!(old_signer.unsign(&new_cookie), None);

        // Tampered payload or tag must be rejected.
        let tampered_payload = format!("admin.42.{}", new_cookie.rsplit('.').next().unwrap());
        assert_eq!(rotated.unsign(&tampered_payload), None);
        let mut tampered_tag = new_cookie.clone();
        let last = tampered_tag.pop().unwrap();
        tampered_tag.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            rotated.verify(&tampered_tag),
            Err(CookieError::InvalidSignature)
        ));
    }
}
