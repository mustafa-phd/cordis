use url::Url;

use crate::error::{FsError, FsErrorCode, FsResult};

/// A location input accepted by [`crate::Fs`] operations.
///
/// Matches `Path = string | readonly string[] | URL` in `packages/fs/core/src/path.ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathInput {
    /// An already-parsed absolute URL.
    Url(Url),
    /// A URL string (with a scheme of at least 2 characters) or a POSIX/Windows/UNC path string.
    Path(String),
    /// A list of literal entry names (cannot contain empty string, `.`, `..`, or `/`; `\` is literal).
    Segments(Vec<String>),
}

impl From<Url> for PathInput {
    fn from(url: Url) -> Self {
        Self::Url(url)
    }
}

impl From<&Url> for PathInput {
    fn from(url: &Url) -> Self {
        Self::Url(url.clone())
    }
}

impl From<String> for PathInput {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

impl From<&str> for PathInput {
    fn from(path: &str) -> Self {
        Self::Path(path.to_owned())
    }
}

impl From<Vec<String>> for PathInput {
    fn from(segments: Vec<String>) -> Self {
        Self::Segments(segments)
    }
}

impl From<&[&str]> for PathInput {
    fn from(segments: &[&str]) -> Self {
        Self::Segments(segments.iter().map(|s| (*s).to_owned()).collect())
    }
}

impl<const N: usize> From<[&str; N]> for PathInput {
    fn from(segments: [&str; N]) -> Self {
        Self::Segments(segments.into_iter().map(str::to_owned).collect())
    }
}

/// Returns whether a string is an absolute URL (scheme of at least two characters followed by `:`).
///
/// Single-letter Windows drive prefixes such as `C:\app` return `false`.
pub fn is_url(path: &str) -> bool {
    let bytes = path.as_bytes();
    let Some(colon) = bytes.iter().position(|&b| b == b':') else {
        return false;
    };
    if colon < 2 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..colon]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

fn is_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

/// Percent-encode characters that the URL parser would strip or reinterpret as delimiters:
/// ASCII controls + space (`0x00..=0x20`), `%`, `?`, `#`, and `\`.
pub fn encode_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        let code = ch as u32;
        if code <= 0x20 || matches!(ch, '%' | '?' | '#' | '\\') {
            out.push_str(&format!("%{:02X}", code));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns `true` if `s` is a valid RFC 3986 scheme with trailing colon (`[a-z][a-z0-9+.-]*:`).
#[inline]
pub fn is_scheme_only(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(':') else {
        return false;
    };
    let bytes = stem.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

/// Strictly decodes `%XX` percent-escapes into UTF-8 while preserving `+` literally,
/// matching JavaScript `decodeURIComponent`.
///
/// Returns `None` if a `%` escape is truncated, contains non-hex digits,
/// or produces invalid UTF-8 bytes.
pub fn decode_percent_strict(input: &str) -> Option<String> {
    if !input.as_bytes().contains(&b'%') {
        return Some(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = cordis_core::hex_nibble(bytes[i + 1])?;
            let lo = cordis_core::hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Strictly percent-decode a URL path segment as UTF-8.
pub fn percent_decode_segment(segment: &str, url: &Url) -> FsResult<String> {
    decode_percent_strict(segment).ok_or_else(|| {
        FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("invalid percent-encoding in {}", url.as_str()),
        )
    })
}

fn invalid(path: &PathInput, message: &str) -> FsError {
    FsError::new(
        FsErrorCode::InvalidPath,
        None,
        format!("{message}, got {path:?}"),
    )
}

fn to_base(base: &Url) -> FsResult<Url> {
    if !is_hierarchical(base) {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(base.clone()),
            format!("expected a base URL with a hierarchical path, got {base}"),
        ));
    }
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    Ok(url)
}

fn is_drive_pipe(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b'|'
}

fn to_segments(names: &[&str], prefix: &str, base: &Url) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    for &name in names {
        if name.is_empty() || name == "." {
            continue;
        }
        let mut encoded = encode_name(name);
        if base.scheme() == "file"
            && is_drive_pipe(name)
            && (segments.is_empty() || segments.last().map(String::as_str) == Some(".."))
        {
            let mut joined = String::from(prefix);
            for seg in &segments {
                joined.push_str(seg);
                joined.push('/');
            }
            joined.push_str(name);
            if let Ok(url) = base.join(&joined) {
                let expected = format!("/{}:", &name[0..1]);
                if url.path() == expected {
                    encoded = format!("{}%7C", &name[0..1]);
                }
            }
        }
        segments.push(encoded);
    }
    segments
}

fn to_reference(mut path: &str, base: &Url) -> String {
    let prefix: String;
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && matches!(bytes[0], b'/' | b'\\')
        && matches!(bytes[1], b'/' | b'\\')
        && !matches!(bytes[2], b'/' | b'\\')
    {
        // UNC / network path: `\\server\share` or `//server/share`
        let rest = &path[2..];
        let host_end = rest.find(['/', '\\']).unwrap_or(rest.len());
        let host = &rest[..host_end];
        prefix = format!("//{host}/");
        path = &rest[host_end..];
    } else if is_drive_path(path) {
        prefix = if base.scheme() == "file" {
            "///".to_owned()
        } else {
            "/".to_owned()
        };
    } else if path.starts_with('/') || path.starts_with('\\') {
        prefix = "/".to_owned();
    } else {
        prefix = "./".to_owned();
    }

    let names: Vec<&str> = path.split(['/', '\\']).collect();
    let segments = to_segments(&names, &prefix, base);
    let last = names.last().copied().unwrap_or("");
    let directory = !segments.is_empty() && (last.is_empty() || last == "." || last == "..");
    let mut out = prefix;
    out.push_str(&segments.join("/"));
    if directory {
        out.push('/');
    }
    out
}

/// Resolve a [`PathInput`] against an optional directory `base` URL.
pub fn resolve_path(path: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
    let input = path.into();
    match &input {
        PathInput::Url(url) => Ok(url.clone()),
        PathInput::Path(s) if is_url(s) => Url::parse(s).map_err(|err| {
            FsError::new(
                FsErrorCode::InvalidPath,
                None,
                format!("expected a valid URL, got {s:?}"),
            )
            .with_cause(err)
        }),
        _ => {
            let Some(base) = base else {
                return Err(invalid(
                    &input,
                    "expected an absolute URL without a base URL",
                ));
            };
            if let PathInput::Segments(names) = &input {
                for name in names {
                    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                        return Err(invalid(&input, "expected names of entries"));
                    }
                }
            }
            let directory = to_base(base)?;
            let reference = match &input {
                PathInput::Path(s) => to_reference(s, &directory),
                PathInput::Segments(names) => {
                    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                    format!("./{}", to_segments(&refs, "./", &directory).join("/"))
                }
                PathInput::Url(_) => unreachable!(),
            };
            directory.join(&reference).map_err(|err| {
                FsError::new(
                    FsErrorCode::InvalidPath,
                    None,
                    format!("expected a base URL with a hierarchical path, got {input:?}"),
                )
                .with_cause(err)
            })
        }
    }
}

/// Fails on a URL with a hierarchical path that is not a valid VFS location
/// (query, fragment, encoded `/` `%2F`, or invalid percent-encoding).
pub fn assert_location(url: &Url) -> FsResult<()> {
    let href = url.as_str();
    let protocol_slashes = format!("{}://", url.scheme());
    if !url.path().starts_with('/') && !href.starts_with(&protocol_slashes) {
        return Ok(());
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || href.ends_with('?')
        || href.ends_with('#')
    {
        return Err(FsError::new(
            FsErrorCode::InvalidPath,
            Some(url.clone()),
            format!("expected a location without a query or fragment, got {href}"),
        ));
    }
    for segment in url.path().split('/') {
        let lower = segment.to_ascii_lowercase();
        if lower.contains("%2f") {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("expected a location without an encoded separator, got {href}"),
            ));
        }
        percent_decode_segment(segment, url)?;
    }
    Ok(())
}

/// Returns whether `url` has a hierarchical path (equivalent to `URL.canParse('.', url)`).
pub fn is_hierarchical(url: &Url) -> bool {
    !url.cannot_be_a_base()
}
