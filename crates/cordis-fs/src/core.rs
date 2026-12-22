macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

pub mod error {
    use serde::{Deserialize, Serialize};
    use std::fmt;
    use std::sync::Arc;
    use url::Url;

    items! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum FsErrorCode {
            NoProvider, NotSupported, NotFound, AlreadyExists, NotADirectory, IsADirectory,
            NotALink, DirectoryNotEmpty, PermissionDenied, InterceptDenied, Busy,
            CrossesDevices, VersionMismatch, InvalidPath, Unknown,
        }
        impl fmt::Display for FsErrorCode { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }

        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct FsError {
            pub code: FsErrorCode,
            pub url: Option<Box<Url>>,
            pub message: String,
            #[serde(skip)] cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
        }
        impl FsError {
            pub fn new(code: FsErrorCode, url: Option<Url>, message: impl Into<String>) -> Self {
                Self { code, url: url.map(Box::new), message: message.into(), cause: None }
            }
            pub fn url(&self) -> Option<&Url> { self.url.as_deref() }
            pub fn with_cause(mut self, c: impl std::error::Error + Send + Sync + 'static) -> Self { self.cause = Some(Arc::new(c)); self }
            pub fn with_shared_cause(mut self, c: Arc<dyn std::error::Error + Send + Sync>) -> Self { self.cause = Some(c); self }
            pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> { self.cause.as_deref() }
            pub fn not_supported(u: Option<Url>, m: impl Into<String>) -> Self { Self::new(FsErrorCode::NotSupported, u, m) }
            pub fn invalid_path(u: Option<Url>, m: impl Into<String>) -> Self { Self::new(FsErrorCode::InvalidPath, u, m) }
            pub fn intercept_denied(u: Option<Url>, m: impl Into<String>) -> Self { Self::new(FsErrorCode::InterceptDenied, u, m) }
        }
        impl PartialEq for FsError { fn eq(&self, o: &Self) -> bool { self.code == o.code && self.url == o.url && self.message == o.message } }
        impl Eq for FsError {}
        impl fmt::Display for FsError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match &self.url {
                    Some(u) => write!(f, "FsError({}, {}): {}", self.code, u, self.message),
                    None => write!(f, "FsError({}): {}", self.code, self.message),
                }
            }
        }
        impl std::error::Error for FsError {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static)) }
        }
        pub type FsResult<T> = Result<T, FsError>;
    }
}

pub mod entry {
    pub use cordis_package_sdk::fs::{DirEntry, EntryType, Stats};
    use serde::{Deserialize, Serialize};
    use url::Url;

    items! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub struct StatOptions { pub follow: bool }
        impl Default for StatOptions { fn default() -> Self { Self { follow: true } } }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct MkdirOptions { pub recursive: bool }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct RemoveOptions { pub recursive: bool, pub force: bool }
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct WriteOptions { pub exclusive: bool, pub mode: Option<u32>, pub atomic: bool, pub if_match: Option<String>, #[serde(default)] pub append: bool }
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct TransferOptions { pub exclusive: bool, pub atomic: bool, pub mode: Option<u32>, pub if_match: Option<String>, #[serde(default)] pub append: bool }
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct WriteResult { pub version: Option<String> }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct VersionedText { pub text: String, pub version: Option<String> }
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct ReadOptions { pub start: Option<i64>, pub end: Option<i64>, pub if_match: Option<String> }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ReadlinkResult { pub target: String }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct RealpathResult { pub url: Url }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ResolveAndStatResult { pub url: Url, pub stats: Stats }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct CopyOptions { pub recursive: bool, pub dereference: bool, pub exclusive: bool, pub atomic: bool }
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct EntryRefData { pub url: Url, pub name: String, pub entry_type: Option<EntryType> }
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)] #[serde(rename_all = "lowercase")] pub enum AccessMode { Exists, Read, Write, Execute }
    }

    pub fn now_millis() -> i64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_millis() as i64,
                Err(e) => -(e.duration().as_millis() as i64),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }
}

pub mod version {
    use crate::entry::{EntryType, Stats};
    use crate::error::{FsError, FsErrorCode, FsResult};
    use url::Url;

    pub fn match_version(
        url: &Url,
        stats: Option<&Stats>,
        if_match: &str,
        prefix: &str,
    ) -> FsResult<()> {
        let f = |c, m| Err(FsError::new(c, Some(url.clone()), m));
        let Some(s) = stats else {
            return f(FsErrorCode::VersionMismatch, format!("missing {url}"));
        };
        if s.entry_type != EntryType::File {
            return f(
                FsErrorCode::VersionMismatch,
                format!("{url} is {:?}", s.entry_type),
            );
        }
        match s.version.as_deref() {
            None => f(
                FsErrorCode::Unknown,
                format!("{prefix} reports no version for {url}"),
            ),
            Some(v) if v != if_match => f(
                FsErrorCode::VersionMismatch,
                format!("{v:?} != {if_match:?}"),
            ),
            Some(_) => Ok(()),
        }
    }
}

pub mod path {
    use crate::error::{FsError, FsResult};
    use std::fmt::Write as _;
    use url::Url;

    items! {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum PathInput { Url(Url), Path(String), Segments(Vec<String>) }
        impl From<Url> for PathInput { fn from(u: Url) -> Self { Self::Url(u) } }
        impl From<&Url> for PathInput { fn from(u: &Url) -> Self { Self::Url(u.clone()) } }
        impl From<String> for PathInput { fn from(p: String) -> Self { Self::Path(p) } }
        impl From<&str> for PathInput { fn from(p: &str) -> Self { Self::Path(p.to_owned()) } }
        impl From<Vec<String>> for PathInput { fn from(s: Vec<String>) -> Self { Self::Segments(s) } }
        impl From<&[&str]> for PathInput { fn from(s: &[&str]) -> Self { Self::Segments(s.iter().map(|v| (*v).to_owned()).collect()) } }
        impl<const N: usize> From<[&str; N]> for PathInput { fn from(s: [&str; N]) -> Self { Self::Segments(s.into_iter().map(str::to_owned).collect()) } }

        fn valid_scheme(b: &[u8]) -> bool { !b.is_empty() && b[0].is_ascii_alphabetic() && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')) }
        pub fn is_url(p: &str) -> bool { p.as_bytes().iter().position(|&c| c == b':').is_some_and(|i| i >= 2 && valid_scheme(&p.as_bytes()[..i])) }
        pub fn is_scheme_only(s: &str) -> bool { s.strip_suffix(':').is_some_and(|st| valid_scheme(st.as_bytes())) }
        pub fn is_hierarchical(url: &Url) -> bool { !url.cannot_be_a_base() }
        pub fn percent_decode_segment(seg: &str, url: &Url) -> FsResult<String> {
            decode_percent_strict(seg).ok_or_else(|| FsError::invalid_path(Some(url.clone()), format!("invalid percent-encoding in {url}")))
        }
    }

    pub fn encode_name(name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        for ch in name.chars() {
            if (ch as u32) <= 0x20 || matches!(ch, '%' | '?' | '#' | '\\') {
                let _ = write!(out, "%{:02X}", ch as u32);
            } else {
                out.push(ch);
            }
        }
        out
    }

    pub fn decode_percent_strict(input: &str) -> Option<String> {
        let b = input.as_bytes();
        if !b.contains(&b'%') {
            return Some(input.to_owned());
        }
        let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
        while i < b.len() {
            if b[i] == b'%' {
                if i + 2 >= b.len() {
                    return None;
                }
                out.push(
                    (cordis_core::hex_nibble(b[i + 1])? << 4) | cordis_core::hex_nibble(b[i + 2])?,
                );
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).ok()
    }

    fn to_segments(names: &[&str], prefix: &str, base: &Url) -> Vec<String> {
        let mut segs: Vec<String> = Vec::new();
        for &n in names {
            if n.is_empty() || n == "." {
                continue;
            }
            let mut enc = encode_name(n);
            let b = n.as_bytes();
            if base.scheme() == "file"
                && b.len() == 2
                && b[0].is_ascii_alphabetic()
                && b[1] == b'|'
                && (segs.is_empty() || segs.last().map(String::as_str) == Some(".."))
            {
                let sep = if segs.is_empty() { "" } else { "/" };
                if base
                    .join(&format!("{prefix}{}{sep}{n}", segs.join("/")))
                    .is_ok_and(|u| u.path() == format!("/{}:", &n[..1]))
                {
                    enc = format!("{}%7C", &n[..1]);
                }
            }
            segs.push(enc);
        }
        segs
    }

    pub fn resolve_path(path: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
        let input = path.into();
        let bad = |m: &str| FsError::invalid_path(None, format!("{m}: {input:?}"));
        match &input {
            PathInput::Url(u) => Ok(u.clone()),
            PathInput::Path(s) if is_url(s) => Url::parse(s).map_err(|e| {
                FsError::invalid_path(None, format!("invalid URL {s:?}")).with_cause(e)
            }),
            _ => {
                let base = base.ok_or_else(|| bad("missing base URL"))?;
                if let PathInput::Segments(ns) = &input
                    && ns
                        .iter()
                        .any(|n| n.is_empty() || n == "." || n == ".." || n.contains('/'))
                {
                    return Err(bad("invalid segment"));
                }
                if !is_hierarchical(base) {
                    return Err(FsError::invalid_path(
                        Some(base.clone()),
                        format!("non-hierarchical {base}"),
                    ));
                }
                let mut dir = base.clone();
                dir.set_query(None);
                dir.set_fragment(None);
                if !dir.path().ends_with('/') {
                    let p = format!("{}/", dir.path());
                    dir.set_path(&p);
                }
                let reference = match &input {
                    PathInput::Path(s) => {
                        let (mut p, b) = (s.as_str(), s.as_bytes());
                        let drive = b.len() >= 3
                            && b[0].is_ascii_alphabetic()
                            && b[1] == b':'
                            && matches!(b[2], b'/' | b'\\');
                        let pref: String = if b.len() >= 3
                            && matches!(b[0], b'/' | b'\\')
                            && matches!(b[1], b'/' | b'\\')
                            && !matches!(b[2], b'/' | b'\\')
                        {
                            let rest = &p[2..];
                            let end = rest.find(['/', '\\']).unwrap_or(rest.len());
                            p = &rest[end..];
                            format!("//{}/", &rest[..end])
                        } else if drive {
                            if dir.scheme() == "file" { "///" } else { "/" }.into()
                        } else if p.starts_with(['/', '\\']) {
                            "/".into()
                        } else {
                            "./".into()
                        };
                        let names: Vec<&str> = p.split(['/', '\\']).collect();
                        let segs = to_segments(&names, &pref, &dir);
                        let is_d = !segs.is_empty()
                            && matches!(names.last().copied().unwrap_or(""), "" | "." | "..");
                        format!("{pref}{}{}", segs.join("/"), if is_d { "/" } else { "" })
                    }
                    PathInput::Segments(ns) => {
                        let refs: Vec<&str> = ns.iter().map(String::as_str).collect();
                        format!("./{}", to_segments(&refs, "./", &dir).join("/"))
                    }
                    PathInput::Url(_) => unreachable!(),
                };
                dir.join(&reference)
                    .map_err(|e| bad("join failed").with_cause(e))
            }
        }
    }

    pub fn assert_location(url: &Url) -> FsResult<()> {
        let href = url.as_str();
        if !url.path().starts_with('/') && !href.starts_with(&format!("{}://", url.scheme())) {
            return Ok(());
        }
        if url.query().is_some() || url.fragment().is_some() || href.ends_with(['?', '#']) {
            return Err(FsError::invalid_path(
                Some(url.clone()),
                format!("query/fragment disallowed: {href}"),
            ));
        }
        for seg in url.path().split('/') {
            if seg.to_ascii_lowercase().contains("%2f") {
                return Err(FsError::invalid_path(
                    Some(url.clone()),
                    format!("encoded '/' disallowed: {href}"),
                ));
            }
            percent_decode_segment(seg, url)?;
        }
        Ok(())
    }
}

pub mod slice {
    use crate::entry::ReadOptions;
    use crate::provider::ByteStream;
    use futures_util::{StreamExt, stream};
    use serde::{Deserialize, Serialize};
    use std::collections::VecDeque;

    items! {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct SliceRange { pub start: Option<i64>, pub end: Option<i64> }
        impl SliceRange {
            pub fn into_read_options(self) -> ReadOptions { ReadOptions { start: self.start, end: self.end, if_match: None } }
        }
        pub fn append_slice(slices: &[SliceRange], start: i64, end: Option<i64>) -> Vec<SliceRange> {
            let mut out = slices.to_vec();
            if start != 0 || end.is_some() { out.push(SliceRange { start: (start != 0).then_some(start), end }); }
            out
        }
        fn off(i: i64, sz: u64) -> u64 { if i < 0 { sz.saturating_sub(i.unsigned_abs()) } else { (i as u64).min(sz) } }
        pub fn resolve_slices(slices: &[SliceRange], size: u64) -> SliceRange {
            let (mut st, mut len) = (0u64, size);
            for &s in slices {
                let (from, to) = (off(s.start.unwrap_or(0), len), s.end.map_or(len, |e| off(e, len)));
                st = st.saturating_add(from);
                len = to.saturating_sub(from);
            }
            let s = st.min(i64::MAX as u64) as i64;
            SliceRange { start: (s != 0).then_some(s), end: Some(st.saturating_add(len).min(i64::MAX as u64) as i64) }
        }
    }

    pub fn slice_stream(source: ByteStream, slice: SliceRange) -> ByteStream {
        let (start, end) = (slice.start.unwrap_or(0), slice.end);
        let abs_end = end.and_then(|e| (e >= 0).then_some(e as u64));
        let limit = abs_end.map(|ae| {
            if start < 0 {
                ae.saturating_add(start.unsigned_abs())
            } else {
                ae
            }
        });
        Box::pin(stream::unfold(
            (source, 0u64, VecDeque::<u8>::new(), false),
            move |(mut src, mut sz, mut tail, mut done)| async move {
                while !done {
                    match src.next().await {
                        Some(Err(err)) => return Some((Err(err), (src, sz, tail, true))),
                        None => {
                            if start < 0 {
                                let n = end
                                    .map_or(sz, |e| off(e, sz))
                                    .saturating_sub(off(start, sz))
                                    as usize;
                                let out: Vec<u8> = tail.drain(..n.min(tail.len())).collect();
                                if !out.is_empty() {
                                    return Some((Ok(out), (src, sz, tail, true)));
                                }
                            }
                            return None;
                        }
                        Some(Ok(chunk)) => {
                            let pos = sz;
                            sz = sz.saturating_add(chunk.len() as u64);
                            let from = if start > 0 {
                                (start as u64).saturating_sub(pos).min(chunk.len() as u64) as usize
                            } else {
                                0
                            };
                            let to_abs = abs_end.map_or(sz, |ae| sz.min(ae));
                            let to_rel =
                                to_abs.saturating_sub(pos).min(chunk.len() as u64) as usize;
                            let part = if from < to_rel {
                                &chunk[from..to_rel]
                            } else {
                                &[]
                            };
                            let keep = if start < 0 {
                                to_abs.saturating_sub(off(start, sz)) as usize
                            } else {
                                end.filter(|&e| e < 0)
                                    .map_or(0, |e| e.unsigned_abs() as usize)
                            };
                            done = limit.is_some_and(|lim| sz >= lim);
                            if start >= 0 && keep == 0 {
                                if !part.is_empty() {
                                    return Some((Ok(part.to_vec()), (src, sz, tail, done)));
                                }
                            } else {
                                tail.extend(part);
                                if tail.len() > keep {
                                    let n = tail.len() - keep;
                                    if start >= 0 {
                                        return Some((
                                            Ok(tail.drain(..n).collect()),
                                            (src, sz, tail, done),
                                        ));
                                    }
                                    tail.drain(..n);
                                }
                            }
                        }
                    }
                }
                None
            },
        ))
    }
}

pub mod write {
    use crate::entry::{EntryType, Stats};
    use crate::error::{FsError, FsErrorCode, FsResult};
    use crate::path::{is_hierarchical, percent_decode_segment};
    use crate::provider::FsProvider;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use url::Url;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    items! {
        pub fn is_temporary_file(name: &str) -> bool {
            let b = name.as_bytes();
            b.len() == 24 && name[..8].eq_ignore_ascii_case(".cordis-") && name[20..].eq_ignore_ascii_case(".tmp") && b[8..20].iter().all(u8::is_ascii_hexdigit)
        }
        pub(crate) fn random_u48() -> u64 {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
            h.finish() & ((1u64 << 48) - 1)
        }
    }

    pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
        let raw = url.path().rsplit('/').next().unwrap_or(url.path());
        let leaf = percent_decode_segment(raw, url)
            .unwrap_or_else(|_| raw.to_owned())
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();
        let mut id = random_u48();
        loop {
            let name = format!(".cordis-{id:012x}.tmp");
            let cand = url.join(&name).map_err(|e| {
                FsError::not_supported(Some(url.clone()), format!("cannot stage beside {url}"))
                    .with_cause(e)
            })?;
            if name != leaf && occupied.is_none_or(|o| o.as_str() != cand.as_str()) {
                return Ok(cand);
            }
            id = (id + 1) & ((1u64 << 48) - 1);
        }
    }

    async fn lstat(url: &Url, prov: &dyn FsProvider) -> FsResult<Option<Stats>> {
        if !prov.supported_ops().stat {
            return Ok(None);
        }
        match prov.stat(url.clone(), false).await {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.code == FsErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn resolve_write_target(
        url: &Url,
        prefix: &str,
        prov: &dyn FsProvider,
        owns: &(impl Fn(&Url) -> bool + ?Sized),
        staged: bool,
    ) -> FsResult<(Url, Option<Stats>)> {
        let chk = |d: &Url| {
            if staged && !is_hierarchical(d) {
                Err(FsError::not_supported(
                    Some(url.clone()),
                    format!("cannot stage beside {d}"),
                ))
            } else {
                Ok(())
            }
        };
        if is_hierarchical(url) && url.path().ends_with('/') {
            return Ok((url.clone(), None));
        }
        if !prov.supported_ops().realpath {
            chk(url)?;
            return Ok((url.clone(), lstat(url, prov).await?));
        }
        let stats = lstat(url, prov).await?;
        let at_path = !prefix.is_empty() && !prefix.ends_with(':');
        let parents = is_hierarchical(url)
            && !prefix.is_empty()
            && url.as_str().len() > prefix.len()
            && url.as_str()[prefix.len()..].contains('/');
        if !parents && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink) {
            chk(url)?;
            return Ok((url.clone(), stats));
        }
        let mut dest = prov.realpath(url.clone()).await?.url;
        if !owns(&dest)
            && at_path
            && let Ok(pu) = Url::parse(prefix)
            && pu.path() != "/"
        {
            let base = prov.realpath(pu).await?.url;
            let b = base.as_str().trim_end_matches('/');
            if dest.as_str() == b {
                if let Ok(u) = Url::parse(prefix) {
                    dest = u;
                }
            } else if let Some(r) = dest
                .as_str()
                .strip_prefix(b)
                .and_then(|s| s.strip_prefix('/'))
                && let Ok(u) = Url::parse(&format!("{prefix}{r}"))
            {
                dest = u;
            }
        }
        if !owns(&dest) {
            return Err(FsError::new(
                FsErrorCode::CrossesDevices,
                Some(url.clone()),
                format!("cross-mount write {url} -> {dest}"),
            ));
        }
        if is_hierarchical(&dest) && dest.path().ends_with('/') {
            return Ok((dest, None));
        }
        chk(&dest)?;
        Ok((dest.clone(), lstat(&dest, prov).await?))
    }
}

pub mod provider {
    use crate::entry::{
        AccessMode, DirEntry, ReadOptions, ReadlinkResult, RealpathResult, ResolveAndStatResult,
        Stats, TransferOptions, WriteResult,
    };
    use crate::error::{FsError, FsResult};
    use crate::fs::{append_encoded_segments, is_root_path, split_parent_leaf};
    use crate::path::is_hierarchical;
    use crate::watcher::{WatchDisposer, Watcher};
    use futures_util::{Stream, StreamExt, stream};
    use serde::{Deserialize, Serialize};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use url::Url;

    items! {
        pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
        pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;
        pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;
        pub fn empty_stream() -> ByteStream { Box::pin(stream::empty()) }
        pub fn bytes_stream(b: Vec<u8>) -> ByteStream { if b.is_empty() { empty_stream() } else { Box::pin(stream::once(async move { Ok(b) })) } }
        pub async fn collect_stream(mut s: ByteStream) -> FsResult<Vec<u8>> {
            let mut out = Vec::new();
            while let Some(c) = s.next().await { out.extend_from_slice(&c?); }
            Ok(out)
        }
        pub struct ReadResult { pub stream: ByteStream, pub version: Option<String> }
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)] #[serde(rename_all = "lowercase")] pub enum RangeCapability { Unsigned, Signed }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct ConditionalCapabilities { pub stat: bool, pub read: bool, pub write: bool }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct Capabilities { pub range: Option<RangeCapability>, pub atomic: bool, pub exclusive: bool, pub conditional: ConditionalCapabilities, #[serde(default)] pub append: bool }
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)] pub struct SupportedOps { pub read: bool, pub write: bool, pub access: bool, pub rename: bool, pub remove: bool, pub stat: bool, pub readdir: bool, pub mkdir: bool, pub copy: bool, pub symlink: bool, pub readlink: bool, pub realpath: bool, pub watch: bool, #[serde(default)] pub set_permissions: bool, #[serde(default)] pub set_times: bool, #[serde(default)] pub set_len: bool }
        impl SupportedOps {
            pub const ALL: Self = Self { read: true, write: true, access: true, rename: true, remove: true, stat: true, readdir: true, mkdir: true, copy: true, symlink: true, readlink: true, realpath: true, watch: true, set_permissions: true, set_times: true, set_len: true };
            pub const WITHOUT_SYMLINKS: Self = Self { symlink: false, readlink: false, realpath: false, ..Self::ALL };
        }
        fn unsup<T: Send + 'static>(url: Url, op: &'static str) -> BoxFuture<'static, FsResult<T>> {
            Box::pin(async move { Err(FsError::not_supported(Some(url), format!("provider does not support {op}()"))) })
        }
        pub trait FsProvider: Send + Sync {
            fn capabilities(&self) -> Capabilities { Capabilities::default() }
            fn supported_ops(&self) -> SupportedOps { SupportedOps::default() }
            fn read(&self, url: Url, _o: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> { unsup(url, "read") }
            fn write(&self, url: Url, _b: ByteStream, _o: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> { unsup(url, "write") }
            fn access(&self, url: Url, _m: AccessMode) -> BoxFuture<'_, FsResult<()>> { unsup(url, "access") }
            fn rename(&self, src: Url, _d: Url) -> BoxFuture<'_, FsResult<()>> { unsup(src, "rename") }
            fn remove(&self, url: Url, _r: bool) -> BoxFuture<'_, FsResult<()>> { unsup(url, "remove") }
            fn stat(&self, url: Url, _f: bool) -> BoxFuture<'_, FsResult<Stats>> { unsup(url, "stat") }
            fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> { unsup(url, "readdir") }
            fn mkdir(&self, url: Url, _r: bool) -> BoxFuture<'_, FsResult<()>> { unsup(url, "mkdir") }
            fn copy(&self, src: Url, _d: Url, _e: bool, _a: bool) -> BoxFuture<'_, FsResult<()>> { unsup(src, "copy") }
            fn symlink(&self, _t: String, url: Url) -> BoxFuture<'_, FsResult<()>> { unsup(url, "symlink") }
            fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<ReadlinkResult>> { unsup(url, "readlink") }
            fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> { unsup(url, "realpath") }
            fn set_permissions(&self, url: Url, _m: u32) -> BoxFuture<'_, FsResult<()>> { unsup(url, "set_permissions") }
            fn set_times(&self, url: Url, _a: Option<i64>, _m: Option<i64>) -> BoxFuture<'_, FsResult<()>> { unsup(url, "set_times") }
            fn set_len(&self, url: Url, _s: u64) -> BoxFuture<'_, FsResult<()>> { unsup(url, "set_len") }
            fn resolve_and_stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
                Box::pin(async move {
                    let fl = follow || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
                    let canonical = if self.supported_ops().realpath {
                        if !fl && let Some((p, l, tr)) = split_parent_leaf(&url) {
                            append_encoded_segments(&self.realpath(p).await?.url, &[l], tr)
                        } else {
                            self.realpath(url).await?.url
                        }
                    } else { url };
                    let stats = self.stat(canonical.clone(), follow).await?;
                    Ok(ResolveAndStatResult { url: canonical, stats })
                })
            }
            fn watch(&self, w: Arc<Watcher>) -> FsResult<WatchDisposer> { Err(FsError::not_supported(Some(w.url().clone()), "provider does not support watch()")) }
            fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> { None }
        }
    }
}

pub mod ref_ {
    use crate::entry::{EntryRefData, EntryType, VersionedText, WriteOptions, WriteResult};
    use crate::error::{FsError, FsResult};
    use crate::fs::Fs;
    use crate::path::{PathInput, assert_location, is_hierarchical, percent_decode_segment};
    use crate::provider::{ByteStream, collect_stream};
    use crate::slice::{SliceRange, append_slice};
    use crate::walk::{GlobOptions, WalkOptions, WalkStream};
    use std::fmt;
    use url::Url;

    items! {
        pub enum WriteSource { Bytes(Vec<u8>), Stream(ByteStream) }
        impl From<Vec<u8>> for WriteSource { fn from(b: Vec<u8>) -> Self { Self::Bytes(b) } }
        impl From<&[u8]> for WriteSource { fn from(b: &[u8]) -> Self { Self::Bytes(b.to_vec()) } }
        impl From<String> for WriteSource { fn from(t: String) -> Self { Self::Bytes(t.into_bytes()) } }
        impl From<&str> for WriteSource { fn from(t: &str) -> Self { Self::Bytes(t.as_bytes().to_vec()) } }
        impl From<ByteStream> for WriteSource { fn from(s: ByteStream) -> Self { Self::Stream(s) } }

        pub(crate) fn entry_name(url: &Url) -> String {
            let raw = url.path().trim_end_matches('/').rsplit('/').next().unwrap_or("");
            percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
        }

        #[derive(Clone)] pub struct EntryRef { pub(crate) fs: Fs, pub(crate) url: Url }
        #[derive(Clone)] pub struct FileRef { pub(crate) fs: Fs, pub(crate) url: Url, pub(crate) slices: Option<Vec<SliceRange>> }
        #[derive(Clone)] pub struct DirRef { pub(crate) fs: Fs, pub(crate) url: Url }
        #[derive(Clone)] pub enum DirEntryRef { File(FileRef), Directory(DirRef), Other { entry: EntryRef, entry_type: EntryType } }

        impl EntryRef {
            pub fn url(&self) -> &Url { &self.url }
            pub fn name(&self) -> String { entry_name(&self.url) }
            pub fn fs(&self) -> &Fs { &self.fs }
            pub fn to_data(&self) -> EntryRefData { EntryRefData { url: self.url.clone(), name: self.name(), entry_type: None } }
            pub async fn set_permissions(&self, mode: u32) -> FsResult<()> { self.fs.set_permissions(self.url.clone(), mode).await }
            pub async fn set_times(&self, a: Option<i64>, m: Option<i64>) -> FsResult<()> { self.fs.set_times(self.url.clone(), a, m).await }
            pub async fn set_len(&self, size: u64) -> FsResult<()> { self.fs.set_len(self.url.clone(), size).await }
        }
        impl FileRef {
            pub(crate) fn new(fs: Fs, url: Url, slices: Option<Vec<SliceRange>>) -> Self { Self { fs, url, slices } }
            pub fn url(&self) -> &Url { &self.url }
            pub fn name(&self) -> String { entry_name(&self.url) }
            pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
                Self { fs: self.fs.clone(), url: self.url.clone(), slices: Some(append_slice(self.slices.as_deref().unwrap_or(&[]), start.unwrap_or(0), end)) }
            }
            pub fn stream(&self, if_match: Option<String>) -> FsResult<ByteStream> { self.fs.read_stream(&self.url, self.slices.as_deref().unwrap_or(&[]), if_match) }
            pub async fn bytes(&self, if_match: Option<String>) -> FsResult<Vec<u8>> { collect_stream(self.stream(if_match)?).await }
            pub async fn text(&self, if_match: Option<String>) -> FsResult<String> { Ok(crate::fs::decode_utf8_strip_bom(self.bytes(if_match).await?)) }
            pub async fn text_with_version(&self, if_match: Option<String>) -> FsResult<VersionedText> { self.fs.read_text_with_version_url(&self.url, self.slices.as_deref().unwrap_or(&[]), if_match).await }
            fn reject_slice(&self, action: &str) -> FsResult<()> { if self.slices.is_some() { Err(FsError::invalid_path(Some(self.url.clone()), format!("cannot {action} a slice"))) } else { Ok(()) } }
            pub async fn write(&self, data: impl Into<WriteSource>, opts: WriteOptions) -> FsResult<WriteResult> { self.reject_slice("write")?; self.fs.write_source(&self.url, data.into(), opts).await }
            pub async fn append(&self, data: impl Into<WriteSource>, mut opts: WriteOptions) -> FsResult<WriteResult> { self.reject_slice("append to")?; opts.append = true; self.fs.write_source(&self.url, data.into(), opts).await }
            pub async fn set_permissions(&self, mode: u32) -> FsResult<()> { self.fs.set_permissions(self.url.clone(), mode).await }
            pub async fn set_times(&self, a: Option<i64>, m: Option<i64>) -> FsResult<()> { self.fs.set_times(self.url.clone(), a, m).await }
            pub async fn set_len(&self, size: u64) -> FsResult<()> { self.reject_slice("set_len on")?; self.fs.set_len(self.url.clone(), size).await }
        }
        impl DirRef {
            pub(crate) fn new(fs: Fs, mut url: Url) -> FsResult<Self> {
                assert_location(&url)?;
                if !is_hierarchical(&url) { return Err(FsError::invalid_path(Some(url.clone()), format!("non-hierarchical {url}"))); }
                if !url.path().ends_with('/') { let p = format!("{}/", url.path()); url.set_path(&p); }
                Ok(Self { fs, url })
            }
            pub fn url(&self) -> &Url { &self.url }
            pub fn name(&self) -> String { entry_name(&self.url) }
            pub fn dir(&self, p: impl Into<PathInput>) -> FsResult<DirRef> { DirRef::new(self.fs.clone(), self.fs.resolve_from(p, Some(&self.url))?) }
            pub fn file(&self, p: impl Into<PathInput>) -> FsResult<FileRef> { Ok(FileRef::new(self.fs.clone(), self.fs.resolve_from(p, Some(&self.url))?, None)) }
            pub async fn list(&self) -> FsResult<Vec<DirEntryRef>> { self.fs.list_dir(&self.url).await }
            pub fn walk(&self, o: WalkOptions) -> FsResult<WalkStream> { self.fs.walk_dir(self.url.clone(), o) }
            pub fn glob(&self, o: GlobOptions) -> FsResult<WalkStream> { self.fs.glob_dir(self.url.clone(), o) }
        }
        impl DirEntryRef {
            pub fn entry_type(&self) -> EntryType { match self { Self::File(_) => EntryType::File, Self::Directory(_) => EntryType::Directory, Self::Other { entry_type, .. } => *entry_type } }
            pub fn url(&self) -> &Url { match self { Self::File(f) => f.url(), Self::Directory(d) => d.url(), Self::Other { entry, .. } => entry.url() } }
            pub fn name(&self) -> String { entry_name(self.url()) }
            pub fn as_file(&self) -> Option<&FileRef> { if let Self::File(f) = self { Some(f) } else { None } }
            pub fn as_dir(&self) -> Option<&DirRef> { if let Self::Directory(d) = self { Some(d) } else { None } }
            pub fn to_data(&self) -> EntryRefData { EntryRefData { url: self.url().clone(), name: self.name(), entry_type: Some(self.entry_type()) } }
        }
        impl fmt::Debug for EntryRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("EntryRef").field("url", &self.url.as_str()).finish() } }
        impl fmt::Debug for FileRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("FileRef").field("url", &self.url.as_str()).field("slices", &self.slices).finish() } }
        impl fmt::Debug for DirRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("DirRef").field("url", &self.url.as_str()).finish() } }
        impl fmt::Debug for DirEntryRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("DirEntryRef").field("url", &self.url().as_str()).field("entry_type", &self.entry_type()).finish() } }
    }
}
