pub mod error {
    use serde::{Deserialize, Serialize};
    use std::{fmt, sync::Arc};
    use url::Url;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum FsErrorCode {
        NoProvider,
        NotSupported,
        NotFound,
        AlreadyExists,
        NotADirectory,
        IsADirectory,
        NotALink,
        DirectoryNotEmpty,
        PermissionDenied,
        InterceptDenied,
        Busy,
        CrossesDevices,
        VersionMismatch,
        InvalidPath,
        Unknown,
    }
    impl fmt::Display for FsErrorCode {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{self:?}")
        }
    }
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct FsError {
        pub code: FsErrorCode,
        pub url: Option<Box<Url>>,
        pub message: String,
        #[serde(skip)]
        cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
    }
    impl FsError {
        pub fn new(code: FsErrorCode, url: Option<Url>, message: impl Into<String>) -> Self {
            Self {
                code,
                url: url.map(Box::new),
                message: message.into(),
                cause: None,
            }
        }
        pub fn url(&self) -> Option<&Url> {
            self.url.as_deref()
        }
        pub fn with_cause(mut self, c: impl std::error::Error + Send + Sync + 'static) -> Self {
            self.cause = Some(Arc::new(c));
            self
        }
        pub fn with_shared_cause(mut self, c: Arc<dyn std::error::Error + Send + Sync>) -> Self {
            self.cause = Some(c);
            self
        }
        pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
            self.cause.as_deref()
        }
        pub fn not_supported(u: Option<Url>, m: impl Into<String>) -> Self {
            Self::new(FsErrorCode::NotSupported, u, m)
        }
        pub fn invalid_path(u: Option<Url>, m: impl Into<String>) -> Self {
            Self::new(FsErrorCode::InvalidPath, u, m)
        }
        pub fn intercept_denied(u: Option<Url>, m: impl Into<String>) -> Self {
            Self::new(FsErrorCode::InterceptDenied, u, m)
        }
    }
    pub(crate) fn fserr(code: FsErrorCode, url: &Url, msg: impl Into<String>) -> FsError {
        FsError::new(code, Some(url.clone()), msg)
    }
    impl PartialEq for FsError {
        fn eq(&self, o: &Self) -> bool {
            self.code == o.code && self.url == o.url && self.message == o.message
        }
    }
    impl Eq for FsError {}
    impl fmt::Display for FsError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if let Some(u) = &self.url {
                write!(f, "FsError({}, {}): {}", self.code, u, self.message)
            } else {
                write!(f, "FsError({}): {}", self.code, self.message)
            }
        }
    }
    impl std::error::Error for FsError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.cause
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }
    pub type FsResult<T> = Result<T, FsError>;
}

pub mod entry {
    pub use cordis_package_sdk::fs::{DirEntry, EntryType, Stats};
    use serde::{Deserialize, Serialize};
    use url::Url;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct StatOptions {
        pub follow: bool,
    }
    impl Default for StatOptions {
        fn default() -> Self {
            Self { follow: true }
        }
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MkdirOptions {
        pub recursive: bool,
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RemoveOptions {
        pub recursive: bool,
        pub force: bool,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WriteOptions {
        pub exclusive: bool,
        pub mode: Option<u32>,
        pub atomic: bool,
        pub if_match: Option<String>,
        #[serde(default)]
        pub append: bool,
        #[serde(default)]
        pub sync: bool,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TransferOptions {
        pub exclusive: bool,
        pub atomic: bool,
        pub mode: Option<u32>,
        pub if_match: Option<String>,
        #[serde(default)]
        pub append: bool,
        #[serde(default)]
        pub sync: bool,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WriteResult {
        pub version: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct VersionedText {
        pub text: String,
        pub version: Option<String>,
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ReadOptions {
        pub start: Option<i64>,
        pub end: Option<i64>,
        pub if_match: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RealpathResult {
        pub url: Url,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ResolveAndStatResult {
        pub url: Url,
        pub stats: Stats,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReaddirEntry {
        pub(crate) name: String,
        pub(crate) entry_type: EntryType,
    }
    impl ReaddirEntry {
        pub fn name(&self) -> String {
            self.name.clone()
        }
        pub fn entry_type(&self) -> EntryType {
            self.entry_type
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn system_time_ms(t: std::time::SystemTime) -> i64 {
        match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        }
    }
    pub fn now_millis() -> i64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            system_time_ms(std::time::SystemTime::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }
}

pub mod version {
    use crate::{
        entry::{EntryType, Stats},
        error::{FsErrorCode, FsResult, fserr},
    };
    use url::Url;
    pub fn match_version(
        url: &Url,
        stats: Option<&Stats>,
        if_match: &str,
        prefix: &str,
    ) -> FsResult<()> {
        let Some(s) = stats else {
            return Err(fserr(
                FsErrorCode::VersionMismatch,
                url,
                format!("missing {url}"),
            ));
        };
        if s.entry_type != EntryType::File {
            return Err(fserr(
                FsErrorCode::VersionMismatch,
                url,
                format!("{url} is {:?}", s.entry_type),
            ));
        }
        match s.version.as_deref() {
            None => Err(fserr(
                FsErrorCode::Unknown,
                url,
                format!("{prefix} reports no version for {url}"),
            )),
            Some(v) if v != if_match => Err(fserr(
                FsErrorCode::VersionMismatch,
                url,
                format!("{v:?} != {if_match:?}"),
            )),
            Some(_) => Ok(()),
        }
    }
}

pub mod path {
    use crate::error::{FsError, FsResult};
    use std::fmt::Write as _;
    use url::Url;
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PathInput {
        Url(Url),
        Path(String),
        Segments(Vec<String>),
    }
    impl From<Url> for PathInput {
        fn from(u: Url) -> Self {
            Self::Url(u)
        }
    }
    impl From<&Url> for PathInput {
        fn from(u: &Url) -> Self {
            Self::Url(u.clone())
        }
    }
    impl From<String> for PathInput {
        fn from(p: String) -> Self {
            Self::Path(p)
        }
    }
    impl From<&str> for PathInput {
        fn from(p: &str) -> Self {
            Self::Path(p.to_owned())
        }
    }
    impl From<Vec<String>> for PathInput {
        fn from(s: Vec<String>) -> Self {
            Self::Segments(s)
        }
    }
    impl From<&[&str]> for PathInput {
        fn from(s: &[&str]) -> Self {
            Self::Segments(s.iter().map(|v| (*v).to_owned()).collect())
        }
    }
    impl<const N: usize> From<[&str; N]> for PathInput {
        fn from(s: [&str; N]) -> Self {
            Self::Segments(s.into_iter().map(str::to_owned).collect())
        }
    }
    fn valid_scheme(b: &[u8]) -> bool {
        !b.is_empty()
            && b[0].is_ascii_alphabetic()
            && b[1..]
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
    }
    pub fn is_url(p: &str) -> bool {
        p.as_bytes()
            .iter()
            .position(|&c| c == b':')
            .is_some_and(|i| i >= 2 && valid_scheme(&p.as_bytes()[..i]))
    }
    pub fn is_scheme_only(s: &str) -> bool {
        s.strip_suffix(':')
            .is_some_and(|st| valid_scheme(st.as_bytes()))
    }
    pub fn is_hierarchical(url: &Url) -> bool {
        !url.cannot_be_a_base()
    }
    pub fn percent_decode_segment(seg: &str, url: &Url) -> FsResult<String> {
        decode_percent_strict(seg).ok_or_else(|| {
            FsError::invalid_path(
                Some(url.clone()),
                format!("invalid percent-encoding in {url}"),
            )
        })
    }
    pub(crate) fn ensure_trailing_slash(url: &mut Url) {
        if !url.path().ends_with('/') {
            let p = format!("{}/", url.path());
            url.set_path(&p);
        }
    }
    #[cfg(feature = "memory")]
    pub(crate) fn with_trailing_slash(url: &Url) -> Url {
        let mut u = url.clone();
        ensure_trailing_slash(&mut u);
        u
    }
    pub(crate) fn is_root_path(url: &Url) -> bool {
        let (p, b) = (url.path(), url.path().as_bytes());
        p.is_empty()
            || p == "/"
            || (url.scheme() == "file"
                && b.len() >= 3
                && b[0] == b'/'
                && b[1].is_ascii_alphabetic()
                && b[2] == b':'
                && (b.len() == 3 || (b.len() == 4 && b[3] == b'/')))
    }
    pub(crate) fn is_trailing_dir(url: &Url) -> bool {
        is_hierarchical(url) && !is_root_path(url) && url.path().ends_with('/')
    }
    pub(crate) fn split_parent_leaf(url: &Url) -> Option<(Url, String, bool)> {
        if !is_hierarchical(url) || is_root_path(url) {
            return None;
        }
        let (path, tr) = (url.path(), url.path().ends_with('/'));
        let trimmed = path.strip_suffix('/').unwrap_or(path);
        let slash = trimmed.rfind('/')?;
        let leaf = &trimmed[slash + 1..];
        if leaf.is_empty() {
            return None;
        }
        let mut parent = url.clone();
        parent.set_path(&trimmed[..=slash]);
        Some((parent, leaf.to_owned(), tr))
    }
    pub(crate) fn append_encoded_segments(base: &Url, segs: &[String], trailing: bool) -> Url {
        let (mut out, mut p) = (base.clone(), base.path().trim_end_matches('/').to_owned());
        for s in segs {
            p.push('/');
            p.push_str(s);
        }
        if (trailing && !p.ends_with('/')) || p.is_empty() {
            p.push('/');
        }
        out.set_path(&p);
        out
    }
    pub(crate) fn normalize_prefix(prefix: &str, check_hier: bool, kind: &str) -> FsResult<String> {
        if prefix.is_empty() {
            return Ok(String::new());
        }
        if is_scheme_only(prefix) {
            return Ok(prefix.to_ascii_lowercase());
        }
        let url = Url::parse(prefix).map_err(|e| {
            FsError::invalid_path(None, format!("invalid {kind} prefix {prefix:?}")).with_cause(e)
        })?;
        assert_location(&url)?;
        let h = url.as_str();
        Ok(
            if (!check_hier || is_hierarchical(&url)) && !h.ends_with('/') {
                format!("{h}/")
            } else {
                h.to_owned()
            },
        )
    }
    pub(crate) fn path_prefix_match(pre: &str, path: &str) -> bool {
        pre.is_empty()
            || path == pre
            || (path.len() > pre.len()
                && path.starts_with(pre)
                && path.as_bytes()[pre.len()] == b'/')
    }
    pub(crate) fn clamp_range(start: Option<i64>, end: Option<i64>, len: u64) -> (u64, u64) {
        let c = |v: i64| {
            if v < 0 {
                len.saturating_sub(v.unsigned_abs())
            } else {
                (v as u64).min(len)
            }
        };
        let a = start.map_or(0, c);
        (a, end.map_or(len, c).max(a))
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
            let (mut enc, b) = (encode_name(n), n.as_bytes());
            if base.scheme() == "file"
                && b.len() == 2
                && b[0].is_ascii_alphabetic()
                && b[1] == b'|'
                && (segs.is_empty() || segs.last().map(String::as_str) == Some(".."))
                && base
                    .join(&format!(
                        "{prefix}{}{}{n}",
                        segs.join("/"),
                        if segs.is_empty() { "" } else { "/" }
                    ))
                    .is_ok_and(|u| u.path() == format!("/{}:", &n[..1]))
            {
                enc = format!("{}%7C", &n[..1]);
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
                ensure_trailing_slash(&mut dir);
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
                    PathInput::Segments(ns) => format!(
                        "./{}",
                        to_segments(
                            &ns.iter().map(String::as_str).collect::<Vec<_>>(),
                            "./",
                            &dir
                        )
                        .join("/")
                    ),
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

pub mod write {
    use crate::{
        entry::{EntryType, Stats},
        error::{FsError, FsErrorCode, FsResult, fserr},
        path::{is_hierarchical, percent_decode_segment},
        provider::FsProvider,
    };
    use std::{
        collections::hash_map::RandomState,
        hash::{BuildHasher, Hasher},
        sync::atomic::{AtomicU64, Ordering},
    };
    use url::Url;
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    pub fn is_temporary_file(name: &str) -> bool {
        let b = name.as_bytes();
        b.len() == 24
            && name[..8].eq_ignore_ascii_case(".cordis-")
            && name[20..].eq_ignore_ascii_case(".tmp")
            && b[8..20].iter().all(u8::is_ascii_hexdigit)
    }
    pub(crate) fn random_u48() -> u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
        h.finish() & ((1u64 << 48) - 1)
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
    pub(crate) async fn stat_opt(
        url: &Url,
        prov: &dyn FsProvider,
        follow: bool,
    ) -> FsResult<Option<Stats>> {
        if !prov.supported_ops().stat {
            return Ok(None);
        }
        match prov.stat(url.clone(), follow).await {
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
            return Ok((url.clone(), stat_opt(url, prov, false).await?));
        }
        let stats = stat_opt(url, prov, false).await?;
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
            && !prefix.is_empty()
            && !prefix.ends_with(':')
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
            return Err(fserr(
                FsErrorCode::CrossesDevices,
                url,
                format!("cross-mount write {url} -> {dest}"),
            ));
        }
        if is_hierarchical(&dest) && dest.path().ends_with('/') {
            return Ok((dest, None));
        }
        chk(&dest)?;
        Ok((dest.clone(), stat_opt(&dest, prov, false).await?))
    }
}

pub mod provider {
    use crate::{
        entry::{
            DirEntry, ReadOptions, RealpathResult, ResolveAndStatResult, Stats, TransferOptions,
            WriteResult,
        },
        error::{FsError, FsResult},
        path::{append_encoded_segments, is_trailing_dir, split_parent_leaf},
        watcher::{WatchDisposer, Watcher},
    };
    use futures_util::{Stream, StreamExt, stream};
    use serde::{Deserialize, Serialize};
    use std::{future::Future, pin::Pin, sync::Arc};
    use url::Url;
    pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
    pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;
    pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;
    pub fn empty_stream() -> ByteStream {
        Box::pin(stream::empty())
    }
    pub fn bytes_stream(b: Vec<u8>) -> ByteStream {
        if b.is_empty() {
            empty_stream()
        } else {
            Box::pin(stream::once(async move { Ok(b) }))
        }
    }
    pub async fn collect_stream(mut s: ByteStream) -> FsResult<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c?);
        }
        Ok(out)
    }
    pub struct ReadResult {
        pub stream: ByteStream,
        pub version: Option<String>,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum RangeCapability {
        Unsigned,
        Signed,
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct ConditionalCapabilities {
        pub stat: bool,
        pub read: bool,
        pub write: bool,
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct Capabilities {
        pub range: Option<RangeCapability>,
        pub atomic: bool,
        pub exclusive: bool,
        pub conditional: ConditionalCapabilities,
        #[serde(default)]
        pub append: bool,
    }
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct SupportedOps {
        pub read: bool,
        pub write: bool,
        pub rename: bool,
        pub remove: bool,
        pub stat: bool,
        pub readdir: bool,
        pub mkdir: bool,
        pub realpath: bool,
        pub watch: bool,
        #[serde(default)]
        pub set_permissions: bool,
    }
    impl SupportedOps {
        pub const ALL: Self = Self {
            read: true,
            write: true,
            rename: true,
            remove: true,
            stat: true,
            readdir: true,
            mkdir: true,
            realpath: true,
            watch: true,
            set_permissions: true,
        };
        pub const WITHOUT_SYMLINKS: Self = Self {
            realpath: false,
            ..Self::ALL
        };
    }
    fn unsup<T: Send + 'static>(url: Url, op: &'static str) -> BoxFuture<'static, FsResult<T>> {
        Box::pin(async move {
            Err(FsError::not_supported(
                Some(url),
                format!("provider does not support {op}()"),
            ))
        })
    }
    pub trait FsProvider: Send + Sync {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps::default()
        }
        fn read(&self, url: Url, _o: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            unsup(url, "read")
        }
        fn write(
            &self,
            url: Url,
            _b: ByteStream,
            _o: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            unsup(url, "write")
        }
        fn rename(&self, src: Url, _d: Url) -> BoxFuture<'_, FsResult<()>> {
            unsup(src, "rename")
        }
        fn remove(&self, url: Url, _r: bool) -> BoxFuture<'_, FsResult<()>> {
            unsup(url, "remove")
        }
        fn stat(&self, url: Url, _f: bool) -> BoxFuture<'_, FsResult<Stats>> {
            unsup(url, "stat")
        }
        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
            unsup(url, "readdir")
        }
        fn mkdir(&self, url: Url, _r: bool) -> BoxFuture<'_, FsResult<()>> {
            unsup(url, "mkdir")
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            unsup(url, "realpath")
        }
        fn set_permissions(&self, url: Url, _m: u32) -> BoxFuture<'_, FsResult<()>> {
            unsup(url, "set_permissions")
        }
        fn resolve_and_stat(
            &self,
            url: Url,
            follow: bool,
        ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
            Box::pin(async move {
                let fl = follow || is_trailing_dir(&url);
                let canonical = if self.supported_ops().realpath {
                    if !fl && let Some((p, l, tr)) = split_parent_leaf(&url) {
                        append_encoded_segments(&self.realpath(p).await?.url, &[l], tr)
                    } else {
                        self.realpath(url).await?.url
                    }
                } else {
                    url
                };
                Ok(ResolveAndStatResult {
                    stats: self.stat(canonical.clone(), follow).await?,
                    url: canonical,
                })
            })
        }
        fn watch(&self, w: Arc<Watcher>) -> FsResult<WatchDisposer> {
            Err(FsError::not_supported(
                Some(w.url().clone()),
                "provider does not support watch()",
            ))
        }
        fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> {
            None
        }
        fn resolve_policy_url(&self, url: Url) -> BoxFuture<'_, Option<FsResult<Url>>> {
            let res = self.resolve_watch_url(&url);
            Box::pin(async move { res })
        }
    }
}

pub mod ref_ {
    use crate::{
        entry::{VersionedText, WriteOptions, WriteResult},
        error::{FsError, FsResult},
        fs::Fs,
        path::percent_decode_segment,
        provider::{ByteStream, collect_stream},
    };
    use std::fmt;
    use url::Url;
    pub enum WriteSource {
        Bytes(Vec<u8>),
        Stream(ByteStream),
    }
    impl From<Vec<u8>> for WriteSource {
        fn from(b: Vec<u8>) -> Self {
            Self::Bytes(b)
        }
    }
    impl From<&[u8]> for WriteSource {
        fn from(b: &[u8]) -> Self {
            Self::Bytes(b.to_vec())
        }
    }
    impl From<String> for WriteSource {
        fn from(t: String) -> Self {
            Self::Bytes(t.into_bytes())
        }
    }
    impl From<&str> for WriteSource {
        fn from(t: &str) -> Self {
            Self::Bytes(t.as_bytes().to_vec())
        }
    }
    impl From<ByteStream> for WriteSource {
        fn from(s: ByteStream) -> Self {
            Self::Stream(s)
        }
    }
    #[derive(Clone)]
    pub struct FileRef {
        pub(crate) fs: Fs,
        pub(crate) url: Url,
        pub(crate) range: Option<(Option<i64>, Option<i64>)>,
    }
    impl FileRef {
        pub(crate) fn new(fs: Fs, url: Url) -> Self {
            Self {
                fs,
                url,
                range: None,
            }
        }
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn name(&self) -> String {
            let raw = self
                .url
                .path()
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("");
            percent_decode_segment(raw, &self.url).unwrap_or_else(|_| raw.to_owned())
        }
        pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
            Self {
                fs: self.fs.clone(),
                url: self.url.clone(),
                range: Some((start, end)),
            }
        }
        pub fn stream(&self, if_match: Option<String>) -> FsResult<ByteStream> {
            self.fs.read_stream(&self.url, self.range, if_match)
        }
        pub async fn bytes(&self, if_match: Option<String>) -> FsResult<Vec<u8>> {
            collect_stream(self.stream(if_match)?).await
        }
        pub async fn text(&self, if_match: Option<String>) -> FsResult<String> {
            Ok(crate::fs::decode_utf8_strip_bom(
                self.bytes(if_match).await?,
            ))
        }
        pub async fn text_with_version(&self, if_match: Option<String>) -> FsResult<VersionedText> {
            self.fs
                .read_text_with_version_url(&self.url, self.range, if_match)
                .await
        }
        fn reject_slice(&self, action: &str) -> FsResult<()> {
            if self.range.is_some() {
                Err(FsError::invalid_path(
                    Some(self.url.clone()),
                    format!("cannot {action} a slice"),
                ))
            } else {
                Ok(())
            }
        }
        pub async fn write(
            &self,
            data: impl Into<WriteSource>,
            opts: WriteOptions,
        ) -> FsResult<WriteResult> {
            self.reject_slice("write")?;
            self.fs.write_source(&self.url, data.into(), opts).await
        }
        pub async fn append(
            &self,
            data: impl Into<WriteSource>,
            mut opts: WriteOptions,
        ) -> FsResult<WriteResult> {
            self.reject_slice("append to")?;
            opts.append = true;
            self.fs.write_source(&self.url, data.into(), opts).await
        }
        pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
            self.fs.set_permissions(self.url.clone(), mode).await
        }
    }
    impl fmt::Debug for FileRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("FileRef")
                .field("url", &self.url.as_str())
                .field("range", &self.range)
                .finish()
        }
    }
}

pub mod intercept {
    use crate::{
        error::FsResult,
        path::{normalize_prefix, path_prefix_match},
    };
    use serde::{Deserialize, Serialize};
    use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
    use url::Url;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    pub struct FsPermissionSet(u8);
    impl FsPermissionSet {
        pub const NONE: Self = Self(0);
        pub const READ: Self = Self(1);
        pub const WRITE: Self = Self(2);
        pub const WATCH: Self = Self(4);
        pub const READ_WATCH: Self = Self(5);
        pub const ALL: Self = Self(7);
        pub const fn empty() -> Self {
            Self::NONE
        }
        pub const fn all() -> Self {
            Self::ALL
        }
        pub const fn is_empty(self) -> bool {
            self.0 == 0
        }
        pub const fn bits(self) -> u8 {
            self.0
        }
        pub const fn contains(self, o: Self) -> bool {
            (self.0 & o.0) == o.0
        }
        pub const fn intersects(self, o: Self) -> bool {
            (self.0 & o.0) != 0
        }
        pub const fn union(self, o: Self) -> Self {
            Self(self.0 | o.0)
        }
        pub const fn intersection(self, o: Self) -> Self {
            Self(self.0 & o.0)
        }
        pub const fn from_bits_truncate(bits: u8) -> Self {
            Self(bits & 7)
        }
    }
    impl BitOr for FsPermissionSet {
        type Output = Self;
        fn bitor(self, r: Self) -> Self {
            Self(self.0 | r.0)
        }
    }
    impl BitOrAssign for FsPermissionSet {
        fn bitor_assign(&mut self, r: Self) {
            self.0 |= r.0;
        }
    }
    impl BitAnd for FsPermissionSet {
        type Output = Self;
        fn bitand(self, r: Self) -> Self {
            Self(self.0 & r.0)
        }
    }
    impl BitAndAssign for FsPermissionSet {
        fn bitand_assign(&mut self, r: Self) {
            self.0 &= r.0;
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsInterceptRule {
        pub prefix: String,
        pub permissions: FsPermissionSet,
    }
    impl FsInterceptRule {
        pub fn new(prefix: impl Into<String>, permissions: FsPermissionSet) -> Self {
            Self {
                prefix: prefix.into(),
                permissions,
            }
        }
    }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsIntercept {
        rules: Option<Vec<FsInterceptRule>>,
        base_url: Option<Url>,
    }
    impl FsIntercept {
        pub fn unrestricted() -> Self {
            Self::default()
        }
        pub fn deny_all() -> Self {
            Self {
                rules: Some(Vec::new()),
                base_url: None,
            }
        }
        pub fn allow(p: impl Into<String>, perms: FsPermissionSet) -> Self {
            Self {
                rules: Some(vec![FsInterceptRule::new(p, perms)]),
                base_url: None,
            }
        }
        pub fn allow_scheme(s: &str, perms: FsPermissionSet) -> Self {
            Self::allow(scheme_prefix(s), perms)
        }
        pub fn with_rule(mut self, p: impl Into<String>, perms: FsPermissionSet) -> Self {
            self.rules
                .get_or_insert_with(Vec::new)
                .push(FsInterceptRule::new(p, perms));
            self
        }
        pub fn with_scheme(self, s: &str, perms: FsPermissionSet) -> Self {
            self.with_rule(scheme_prefix(s), perms)
        }
        pub fn with_base_url(mut self, base_url: Url) -> Self {
            self.base_url = Some(base_url);
            self
        }
        pub fn is_unrestricted(&self) -> bool {
            self.rules.is_none()
        }
        pub fn rules(&self) -> Option<&[FsInterceptRule]> {
            self.rules.as_deref()
        }
        pub fn base_url(&self) -> Option<&Url> {
            self.base_url.as_ref()
        }
        pub fn intersect(&self, other: &Self) -> Self {
            let base_url = other.base_url.clone().or_else(|| self.base_url.clone());
            let rules = match (&self.rules, &other.rules) {
                (None, r) | (r, None) => r.clone(),
                (Some(lhs), Some(rhs)) => {
                    let mut out = Vec::new();
                    for a in lhs {
                        let Ok(na) = normalize_prefix(&a.prefix, true, "intercept") else {
                            continue;
                        };
                        for b in rhs {
                            let perms = a.permissions & b.permissions;
                            if perms.is_empty() {
                                continue;
                            }
                            let Ok(nb) = normalize_prefix(&b.prefix, true, "intercept") else {
                                continue;
                            };
                            let p = if prefix_contains(&na, &nb) {
                                nb
                            } else if prefix_contains(&nb, &na) {
                                na.clone()
                            } else {
                                continue;
                            };
                            push_or_merge(&mut out, p, perms);
                        }
                    }
                    Some(out)
                }
            };
            Self { rules, base_url }
        }
    }
    fn scheme_prefix(s: &str) -> String {
        let s = s.to_ascii_lowercase();
        if s.ends_with(':') { s } else { format!("{s}:") }
    }
    fn push_or_merge(rules: &mut Vec<FsInterceptRule>, prefix: String, perms: FsPermissionSet) {
        if let Some(r) = rules.iter_mut().find(|r| r.prefix == prefix) {
            r.permissions |= perms;
        } else {
            rules.push(FsInterceptRule::new(prefix, perms));
        }
    }
    fn prefix_contains(outer: &str, inner: &str) -> bool {
        if outer.is_empty() {
            return true;
        }
        if inner.is_empty() {
            return false;
        }
        if let Some(os) = outer.strip_suffix(':') {
            return inner
                .strip_suffix(':')
                .map_or_else(|| inner.split(':').next() == Some(os), |s| s == os);
        }
        !inner.ends_with(':')
            && path_prefix_match(outer.trim_end_matches('/'), inner.trim_end_matches('/'))
    }
    #[derive(Debug, Clone)]
    pub struct FsPolicy {
        intercept: FsIntercept,
        unrestricted: bool,
        rules: Vec<(String, FsPermissionSet)>,
    }
    impl FsPolicy {
        pub fn compile(intercept: FsIntercept) -> FsResult<Self> {
            let (mut norm, mut rules, unrestricted) =
                (Vec::new(), Vec::new(), intercept.rules.is_none());
            if let Some(raw) = &intercept.rules {
                for r in raw {
                    push_or_merge(
                        &mut norm,
                        normalize_prefix(&r.prefix, true, "intercept")?,
                        r.permissions,
                    );
                }
                rules.extend(
                    norm.iter()
                        .filter(|r| !r.permissions.is_empty())
                        .map(|r| (r.prefix.clone(), r.permissions)),
                );
                rules.sort_by_key(|(p, _)| p.len());
            }
            Ok(Self {
                intercept: FsIntercept {
                    rules: intercept.rules.as_ref().map(|_| norm),
                    base_url: intercept.base_url,
                },
                unrestricted,
                rules,
            })
        }
        pub fn intercept(&self) -> &FsIntercept {
            &self.intercept
        }
        pub fn permits(&self, url: &Url, req: FsPermissionSet) -> bool {
            if self.unrestricted || req.is_empty() {
                return true;
            }
            let (href, mut g) = (url.as_str(), FsPermissionSet::NONE);
            self.rules.iter().any(|(p, perms)| {
                if prefix_contains(p, href) {
                    g |= *perms;
                }
                g.contains(req)
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        pub(crate) fn confinement_root(&self, url: &Url, req: FsPermissionSet) -> Option<Url> {
            if self.unrestricted || req.is_empty() || url.scheme() != "file" {
                return None;
            }
            let (href, mut g, mut best) = (url.as_str(), FsPermissionSet::NONE, None);
            for (p, perms) in &self.rules {
                if !prefix_contains(p, href) {
                    continue;
                }
                let prev = g;
                g |= *perms;
                if p.is_empty() || p.ends_with(':') {
                    if g.contains(req) {
                        return None;
                    }
                    continue;
                }
                if g.contains(req) && (best.is_none() || perms.intersects(req) || g != prev) {
                    best = Some(p.trim_end_matches('/'));
                }
            }
            Url::parse(best?).ok()
        }
    }
}

pub mod watcher {
    use crate::{
        error::FsError,
        filter::WatchFilter,
        intercept::{FsPermissionSet, FsPolicy},
        write::is_temporary_file,
    };
    use cordis_core::lock::{read, write};
    use serde::{Deserialize, Serialize};
    use std::{
        collections::HashMap,
        sync::{Arc, RwLock},
    };
    use url::Url;
    pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
    pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
    pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
    pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
    pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;
    #[derive(Debug, Clone, Default)]
    pub struct WatchOptions {
        pub filter: Option<WatchFilter>,
        pub debounce_ms: Option<u64>,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum WatchEventKind {
        Create,
        Modify,
        Remove,
        Any,
        CreateDir,
        RemoveDir,
    }
    impl WatchEventKind {
        pub const fn is_dir(self) -> bool {
            matches!(self, Self::CreateDir | Self::RemoveDir)
        }
        pub const fn is_file(self) -> bool {
            !self.is_dir()
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct WatchEvent {
        pub url: Url,
        pub kind: WatchEventKind,
    }
    impl WatchEvent {
        pub const fn is_dir(&self) -> bool {
            self.kind.is_dir()
        }
        pub const fn is_file(&self) -> bool {
            self.kind.is_file()
        }
    }
    enum Hook {
        Change(ChangeListener),
        Event(EventListener),
        Ready(ReadyListener),
        Error(ErrorListener),
    }
    #[derive(Default)]
    struct State {
        next_id: u64,
        hooks: HashMap<u64, Hook>,
        ready: bool,
        closed: bool,
        disposer: Option<WatchDisposer>,
        unregister: Option<WatchDisposer>,
    }
    pub struct Watcher {
        url: Url,
        options: WatchOptions,
        policy: Option<Arc<FsPolicy>>,
        state: RwLock<State>,
    }
    impl Watcher {
        pub fn new(url: Url, options: WatchOptions) -> Self {
            Self {
                url,
                options,
                policy: None,
                state: RwLock::new(State::default()),
            }
        }
        pub fn with_policy(mut self, p: Option<Arc<FsPolicy>>) -> Self {
            self.policy = p;
            self
        }
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn options(&self) -> &WatchOptions {
            &self.options
        }
        pub fn policy(&self) -> Option<&Arc<FsPolicy>> {
            self.policy.as_ref()
        }
        pub fn is_ready(&self) -> bool {
            read(&self.state).ready
        }
        pub fn is_closed(&self) -> bool {
            read(&self.state).closed
        }
        fn swap_slot(
            &self,
            v: Option<WatchDisposer>,
            slot: fn(&mut State) -> &mut Option<WatchDisposer>,
        ) -> Option<WatchDisposer> {
            let mut s = write(&self.state);
            if s.closed {
                v
            } else {
                std::mem::replace(slot(&mut s), v)
            }
        }
        pub(crate) fn set_disposer(&self, d: Option<WatchDisposer>) -> Option<WatchDisposer> {
            self.swap_slot(d, |s| &mut s.disposer)
        }
        pub(crate) fn set_unregister(&self, u: Option<WatchDisposer>) -> Option<WatchDisposer> {
            self.swap_slot(u, |s| &mut s.unregister)
        }
        pub fn on_change(
            self: &Arc<Self>,
            l: impl Fn(Url) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.add_hook(Hook::Change(Arc::new(l))).0
        }
        pub fn on_event(
            self: &Arc<Self>,
            l: impl Fn(WatchEvent) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.add_hook(Hook::Event(Arc::new(l))).0
        }
        pub fn on_error(
            self: &Arc<Self>,
            l: impl Fn(FsError) + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            self.add_hook(Hook::Error(Arc::new(l))).0
        }
        pub fn on_ready(
            self: &Arc<Self>,
            l: impl Fn() + Send + Sync + 'static,
        ) -> Box<dyn FnOnce() + Send> {
            let cb: ReadyListener = Arc::new(l);
            let (unsub, ready) = self.add_hook(Hook::Ready(Arc::clone(&cb)));
            if ready {
                cb();
            }
            unsub
        }
        pub fn emit_change(&self, url: Url) {
            self.emit_event(WatchEvent {
                url,
                kind: WatchEventKind::Any,
            });
        }
        fn add_hook(self: &Arc<Self>, hook: Hook) -> (Box<dyn FnOnce() + Send>, bool) {
            let (id, ready) = {
                let mut s = write(&self.state);
                if s.closed {
                    return (Box::new(|| {}), false);
                }
                s.next_id += 1;
                let id = s.next_id;
                s.hooks.insert(id, hook);
                (id, s.ready)
            };
            let weak = Arc::downgrade(self);
            (
                Box::new(move || {
                    if let Some(w) = weak.upgrade() {
                        drop(write(&w.state).hooks.remove(&id));
                    }
                }),
                ready,
            )
        }
        pub fn emit_event(&self, ev: WatchEvent) {
            if (ev.url.as_str() != self.url.as_str()
                && is_temporary_file(ev.url.path().rsplit('/').next().unwrap_or("")))
                || self
                    .policy
                    .as_ref()
                    .is_some_and(|p| !p.permits(&ev.url, FsPermissionSet::WATCH))
            {
                return;
            }
            let (evs, chs) = {
                let s = read(&self.state);
                if s.closed {
                    return;
                }
                (
                    s.hooks
                        .values()
                        .filter_map(|h| match h {
                            Hook::Event(f) => Some(Arc::clone(f)),
                            _ => None,
                        })
                        .collect::<Vec<_>>(),
                    if ev.is_file() {
                        s.hooks
                            .values()
                            .filter_map(|h| match h {
                                Hook::Change(f) => Some(Arc::clone(f)),
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    },
                )
            };
            evs.into_iter().for_each(|l| l(ev.clone()));
            chs.into_iter().for_each(|l| l(ev.url.clone()));
        }
        pub fn emit_ready(&self) {
            let ls: Vec<_> = {
                let mut s = write(&self.state);
                if s.closed || s.ready {
                    return;
                }
                s.ready = true;
                s.hooks
                    .values()
                    .filter_map(|h| match h {
                        Hook::Ready(f) => Some(Arc::clone(f)),
                        _ => None,
                    })
                    .collect()
            };
            ls.into_iter().for_each(|l| l());
        }
        pub fn emit_error(&self, err: FsError) {
            let ls: Vec<_> = {
                let s = read(&self.state);
                if s.closed {
                    return;
                }
                s.hooks
                    .values()
                    .filter_map(|h| match h {
                        Hook::Error(f) => Some(Arc::clone(f)),
                        _ => None,
                    })
                    .collect()
            };
            ls.into_iter().for_each(|l| l(err.clone()));
        }
        pub fn dispose(&self) {
            let (d, u, hooks) = {
                let mut s = write(&self.state);
                if s.closed {
                    return;
                }
                s.closed = true;
                (
                    s.disposer.take(),
                    s.unregister.take(),
                    std::mem::take(&mut s.hooks),
                )
            };
            drop(hooks);
            if let Some(d) = d {
                d();
            }
            if let Some(u) = u {
                u();
            }
        }
    }
    impl Drop for Watcher {
        fn drop(&mut self) {
            self.dispose();
        }
    }
}

pub(crate) fn unescape_glob(s: &str) -> String {
    let (mut out, mut cs) = (String::with_capacity(s.len()), s.chars());
    while let Some(c) = cs.next() {
        out.push(if c == '\\' {
            cs.next().unwrap_or('\\')
        } else {
            c
        });
    }
    out
}

pub mod glob {
    use std::{
        cell::RefCell,
        cmp::Ordering,
        collections::{HashMap, HashSet},
        fmt,
    };
    const MAX_BRACE_DEPTH: usize = 16;
    const MAX_EXPANDED: usize = 4096;
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GlobError {
        UnclosedBracket { pattern: String },
        UnclosedBrace { pattern: String },
        NestedBraceTooDeep { pattern: String, max_depth: usize },
        PatternTooComplex { pattern: String, max_states: usize },
    }
    impl fmt::Display for GlobError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::UnclosedBracket { pattern } => write!(f, "unclosed '[' in {pattern:?}"),
                Self::UnclosedBrace { pattern } => write!(f, "unclosed '{{' in {pattern:?}"),
                Self::NestedBraceTooDeep { pattern, max_depth } => {
                    write!(f, "brace depth > {max_depth} in {pattern:?}")
                }
                Self::PatternTooComplex {
                    pattern,
                    max_states,
                } => write!(f, "glob {pattern:?} exceeds cap {max_states}"),
            }
        }
    }
    impl std::error::Error for GlobError {}
    #[derive(Debug, Clone)]
    struct BracketClass {
        ascii: [u64; 2],
        unicode: Box<[(char, char)]>,
        negated: bool,
    }
    impl BracketClass {
        fn matches(&self, ch: char) -> bool {
            if ch == '/' {
                return false;
            }
            let hit = if ch.is_ascii() {
                let b = ch as usize;
                (self.ascii[b >> 6] & (1u64 << (b & 63))) != 0
            } else {
                self.unicode
                    .binary_search_by(|&(lo, hi)| {
                        if ch < lo {
                            Ordering::Greater
                        } else if ch > hi {
                            Ordering::Less
                        } else {
                            Ordering::Equal
                        }
                    })
                    .is_ok()
            };
            hit != self.negated
        }
    }
    #[derive(Debug, Clone)]
    enum Inst {
        Match,
        Fail,
        Jump(usize),
        Split(usize, usize),
        AnyNonSlash(usize),
        AnyChar(usize),
        Lit(char, usize),
        Bracket(BracketClass, usize),
    }
    #[derive(Debug, Clone)]
    struct Nfa {
        code: Vec<Inst>,
        start: usize,
    }
    struct NfaScratch {
        cur: Vec<usize>,
        nxt: Vec<usize>,
        seen: Vec<u32>,
        stack: Vec<usize>,
        epoch: u32,
    }
    thread_local! {
        static NFA_SCRATCH: RefCell<NfaScratch> = const {
            RefCell::new(NfaScratch {
                cur: Vec::new(),
                nxt: Vec::new(),
                seen: Vec::new(),
                stack: Vec::new(),
                epoch: 0,
            })
        };
    }
    #[derive(Debug, Clone)]
    enum PatRepr {
        Lit(String),
        Nfa(Nfa),
    }
    #[derive(Debug, Clone)]
    pub struct GlobPattern(PatRepr);
    impl GlobPattern {
        pub fn compile(pat: &str) -> Self {
            let p = pat.trim_end_matches('/');
            Self(match as_literal(p, false) {
                Some(lit) => PatRepr::Lit(lit),
                None => PatRepr::Nfa(Nfa::compile(p, false, usize::MAX).unwrap()),
            })
        }
        pub fn matches(&self, path: &str) -> bool {
            let p = path.trim_start_matches('/');
            match &self.0 {
                PatRepr::Lit(l) => l == p,
                PatRepr::Nfa(n) => n.is_match(p),
            }
        }
    }
    #[derive(Debug, Clone, Default)]
    pub struct GlobMatcher {
        literals: HashSet<String>,
        nfas: Vec<Nfa>,
        prefix_buckets: HashMap<String, Vec<usize>>,
        fallback: Vec<usize>,
        states: usize,
    }
    impl GlobMatcher {
        pub fn try_new(raw: &[String]) -> Result<Self, GlobError> {
            let mut m = Self::default();
            for r in raw {
                m.push_raw(r)?;
            }
            Ok(m)
        }
        pub fn new(raw: &[String]) -> Self {
            let mut m = Self::default();
            for r in raw {
                let _ = m.push_raw(r);
            }
            m
        }
        pub fn is_match(&self, path: &str) -> bool {
            let n = path.trim_start_matches('/');
            if n.is_empty() {
                return false;
            }
            if self.literals.contains(n) {
                return true;
            }
            let first = n.split('/').next().unwrap_or(n);
            if let Some(bucket) = self.prefix_buckets.get(first)
                && bucket.iter().any(|&i| self.nfas[i].is_match(n))
            {
                return true;
            }
            self.fallback.iter().any(|&i| self.nfas[i].is_match(n))
        }
        fn push_raw(&mut self, raw: &str) -> Result<(), GlobError> {
            let t = raw.trim_start_matches('/');
            if t.is_empty() {
                return Ok(());
            }
            if let Some(lit) = as_literal(t, true) {
                self.literals.insert(lit);
                return Ok(());
            }
            let nfa = Nfa::compile(t, true, MAX_EXPANDED)?;
            if self.states + nfa.code.len() > MAX_EXPANDED {
                return Err(GlobError::PatternTooComplex {
                    pattern: raw.into(),
                    max_states: MAX_EXPANDED,
                });
            }
            self.states += nfa.code.len();
            let idx = self.nfas.len();
            self.nfas.push(nfa);
            if let Some(prefix) = static_first_segment(t) {
                self.prefix_buckets.entry(prefix).or_default().push(idx);
            } else {
                self.fallback.push(idx);
            }
            Ok(())
        }
    }
    fn static_first_segment(t: &str) -> Option<String> {
        let (first, _) = t.split_once('/')?;
        as_literal(first, true)
    }
    fn as_literal(s: &str, braces: bool) -> Option<String> {
        let mut cs = s.chars();
        while let Some(c) = cs.next() {
            if c == '\\' {
                cs.next()?;
            } else if matches!(c, '*' | '?' | '[') || (braces && c == '{') {
                return None;
            }
        }
        Some(super::unescape_glob(s))
    }
    fn compile_bracket(s: &str) -> Option<(BracketClass, usize)> {
        let mut it = s[1..].char_indices().peekable();
        let negated = it.peek().is_some_and(|&(_, c)| c == '!' || c == '^');
        if negated {
            it.next();
        }
        let (mut ascii, mut unicode, mut first) = ([0u64; 2], Vec::<(char, char)>::new(), true);
        let mut add_range = |a: char, b: char| {
            let (lo, hi) = (a.min(b), a.max(b));
            let (lo_u, hi_u) = (lo as u32, hi as u32);
            if lo_u < 128 {
                let end = hi_u.min(127) as usize;
                for c in (lo_u as usize)..=end {
                    ascii[c >> 6] |= 1u64 << (c & 63);
                }
            }
            if hi_u >= 128 {
                let start = char::from_u32(lo_u.max(128)).unwrap();
                unicode.push((start, hi));
            }
        };
        while let Some((idx, c)) = it.next() {
            if c == ']' && !first {
                unicode.sort_unstable_by_key(|&(lo, _)| lo);
                let mut merged: Vec<(char, char)> = Vec::with_capacity(unicode.len());
                for (lo, hi) in unicode {
                    if let Some(last) = merged.last_mut()
                        && (lo as u32) <= (last.1 as u32).saturating_add(1)
                    {
                        if hi > last.1 {
                            last.1 = hi;
                        }
                        continue;
                    }
                    merged.push((lo, hi));
                }
                return Some((
                    BracketClass {
                        ascii,
                        unicode: merged.into_boxed_slice(),
                        negated,
                    },
                    2 + idx,
                ));
            }
            first = false;
            let a = if c == '\\' { it.next()?.1 } else { c };
            if it.peek().is_some_and(|&(_, n)| n == '-') {
                let saved = it.clone();
                it.next();
                if let Some(&(_, ec)) = it.peek()
                    && ec != ']'
                {
                    it.next();
                    let b = if ec == '\\' { it.next()?.1 } else { ec };
                    add_range(a, b);
                    continue;
                }
                it = saved;
            }
            add_range(a, a);
        }
        None
    }
    fn bracket_len(s: &str) -> Option<usize> {
        let mut it = s[1..].char_indices().peekable();
        if it.peek().is_some_and(|&(_, c)| c == '!' || c == '^') {
            it.next();
        }
        let mut first = true;
        while let Some((idx, c)) = it.next() {
            if c == ']' && !first {
                return Some(2 + idx);
            }
            first = false;
            if c == '\\' {
                it.next()?;
            }
            if it.peek().is_some_and(|&(_, n)| n == '-') {
                let saved = it.clone();
                it.next();
                if let Some(&(_, ec)) = it.peek()
                    && ec != ']'
                {
                    it.next();
                    if ec == '\\' {
                        it.next()?;
                    }
                    continue;
                }
                it = saved;
            }
        }
        None
    }
    impl Nfa {
        fn compile(pat: &str, braces: bool, cap: usize) -> Result<Self, GlobError> {
            let mut c = Compiler {
                code: Vec::new(),
                pat,
                braces,
                cap,
            };
            let (start, tails) = c.seq(pat.trim_start_matches('/'), 0, true)?;
            let m = c.emit(Inst::Match)?;
            c.patch(tails, m);
            Ok(Self {
                code: c.code,
                start,
            })
        }
        fn is_match(&self, text: &str) -> bool {
            NFA_SCRATCH.with(|cell| {
                let mut sc = cell.borrow_mut();
                let sc = &mut *sc;
                if sc.seen.len() < self.code.len() {
                    sc.seen.resize(self.code.len(), 0);
                }
                sc.cur.clear();
                sc.nxt.clear();
                sc.stack.clear();
                let next_epoch = |seen: &mut [u32], epoch: &mut u32| -> u32 {
                    *epoch = epoch.wrapping_add(1);
                    if *epoch == 0 {
                        seen.fill(0);
                        *epoch = 1;
                    }
                    *epoch
                };
                let add = |st: usize,
                           list: &mut Vec<usize>,
                           seen: &mut [u32],
                           stack: &mut Vec<usize>,
                           g: u32| {
                    stack.clear();
                    stack.push(st);
                    while let Some(s) = stack.pop() {
                        if seen[s] == g {
                            continue;
                        }
                        seen[s] = g;
                        match self.code[s] {
                            Inst::Jump(a) => stack.push(a),
                            Inst::Split(a, b) => {
                                stack.push(b);
                                stack.push(a);
                            }
                            Inst::Fail => {}
                            _ => list.push(s),
                        }
                    }
                };
                let mut g = next_epoch(&mut sc.seen, &mut sc.epoch);
                add(self.start, &mut sc.cur, &mut sc.seen, &mut sc.stack, g);
                for ch in text.chars() {
                    g = next_epoch(&mut sc.seen, &mut sc.epoch);
                    sc.nxt.clear();
                    for &s in &sc.cur {
                        match &self.code[s] {
                            Inst::AnyNonSlash(t) if ch != '/' => {
                                add(*t, &mut sc.nxt, &mut sc.seen, &mut sc.stack, g);
                            }
                            Inst::AnyChar(t) => {
                                add(*t, &mut sc.nxt, &mut sc.seen, &mut sc.stack, g);
                            }
                            Inst::Lit(c, t) if *c == ch => {
                                add(*t, &mut sc.nxt, &mut sc.seen, &mut sc.stack, g);
                            }
                            Inst::Bracket(b, t) if b.matches(ch) => {
                                add(*t, &mut sc.nxt, &mut sc.seen, &mut sc.stack, g);
                            }
                            _ => {}
                        }
                    }
                    std::mem::swap(&mut sc.cur, &mut sc.nxt);
                    if sc.cur.is_empty() {
                        return false;
                    }
                }
                sc.cur.iter().any(|&s| matches!(self.code[s], Inst::Match))
            })
        }
    }
    struct Compiler<'a> {
        code: Vec<Inst>,
        pat: &'a str,
        braces: bool,
        cap: usize,
    }
    impl<'a> Compiler<'a> {
        fn emit(&mut self, i: Inst) -> Result<usize, GlobError> {
            if self.code.len() >= self.cap {
                return Err(GlobError::PatternTooComplex {
                    pattern: self.pat.into(),
                    max_states: self.cap,
                });
            }
            self.code.push(i);
            Ok(self.code.len() - 1)
        }
        fn one(&mut self, i: Inst) -> Result<(usize, Vec<usize>), GlobError> {
            let id = self.emit(i)?;
            Ok((id, vec![id]))
        }
        fn star(&mut self, any: fn(usize) -> Inst) -> Result<(usize, Vec<usize>), GlobError> {
            let sp = self.emit(Inst::Split(0, 0))?;
            let a = self.emit(any(sp))?;
            self.code[sp] = Inst::Split(a, 0);
            Ok((sp, vec![sp]))
        }
        fn patch(&mut self, list: Vec<usize>, target: usize) {
            for i in list {
                if let Inst::Jump(a)
                | Inst::AnyNonSlash(a)
                | Inst::AnyChar(a)
                | Inst::Lit(_, a)
                | Inst::Bracket(_, a)
                | Inst::Split(_, a) = &mut self.code[i]
                {
                    *a = target;
                }
            }
        }
        fn find_brace(s: &str) -> Option<(Vec<&str>, usize)> {
            let (b, mut i, mut nest, mut start, mut alts) =
                (s.as_bytes(), 1, 0usize, 1, Vec::new());
            while i < b.len() {
                match b[i] {
                    b'\\' => i = (i + 2).min(b.len()),
                    b'[' => i += bracket_len(&s[i..]).unwrap_or(1),
                    b'{' => {
                        nest += 1;
                        i += 1;
                    }
                    b',' if nest == 0 => {
                        alts.push(&s[start..i]);
                        start = i + 1;
                        i += 1;
                    }
                    b'}' if nest == 0 => {
                        alts.push(&s[start..i]);
                        return Some((alts, i + 1));
                    }
                    b'}' => {
                        nest -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            None
        }
        fn seq(
            &mut self,
            s: &str,
            depth: usize,
            at_start: bool,
        ) -> Result<(usize, Vec<usize>), GlobError> {
            let s = if at_start {
                s.trim_start_matches('/')
            } else {
                s
            };
            let (b, mut i, mut head, mut tails) = (s.as_bytes(), 0, None, Vec::new());
            while i < b.len() {
                let (st, nt) = match b[i] {
                    b'\\' => {
                        let ch = s[i + 1..].chars().next();
                        i += 1 + ch.map_or(0, char::len_utf8);
                        match ch {
                            Some(c) => self.one(Inst::Lit(c, 0))?,
                            None => (self.emit(Inst::Fail)?, Vec::new()),
                        }
                    }
                    b'{' if self.braces => {
                        if let Some((alts, len)) = Self::find_brace(&s[i..]) {
                            if depth >= MAX_BRACE_DEPTH {
                                return Err(GlobError::NestedBraceTooDeep {
                                    pattern: self.pat.into(),
                                    max_depth: MAX_BRACE_DEPTH,
                                });
                            }
                            i += len;
                            let mut comp = Vec::with_capacity(alts.len());
                            for a in alts {
                                comp.push(self.seq(a, depth + 1, at_start && head.is_none())?);
                            }
                            let (mut cur, mut all_t) = comp.pop().unwrap();
                            while let Some((as_, at_)) = comp.pop() {
                                cur = self.emit(Inst::Split(as_, cur))?;
                                all_t.extend(at_);
                            }
                            (cur, all_t)
                        } else {
                            i += 1;
                            self.one(Inst::Lit('{', 0))?
                        }
                    }
                    b'/' if s[i..].starts_with("/**") && i + 3 == b.len() => {
                        i += 3;
                        let (sp, _) = self.star(Inst::AnyChar)?;
                        let sl = self.emit(Inst::Lit('/', sp))?;
                        let opt = self.emit(Inst::Split(sl, 0))?;
                        (opt, vec![sp, opt])
                    }
                    b'*' => {
                        let (prev_slash, mut j) = (i == 0 || b[i - 1] == b'/', i);
                        while j < b.len() && b[j] == b'*' {
                            j += 1;
                        }
                        if j - i == 2 && prev_slash && (j == b.len() || b[j] == b'/') {
                            let has_slash = j < b.len() && b[j] == b'/';
                            i = if has_slash { j + 1 } else { j };
                            if has_slash {
                                let sp = self.emit(Inst::Split(0, 0))?;
                                let any = self.emit(Inst::AnyChar(sp))?;
                                let sl = self.emit(Inst::Lit('/', 0))?;
                                let sp2 = self.emit(Inst::Split(any, sl))?;
                                self.code[sp] = Inst::Split(any, sl);
                                let skip = self.emit(Inst::Split(sp2, 0))?;
                                (skip, vec![sl, skip])
                            } else {
                                self.star(Inst::AnyChar)?
                            }
                        } else {
                            i = j;
                            self.star(Inst::AnyNonSlash)?
                        }
                    }
                    b'?' => {
                        i += 1;
                        self.one(Inst::AnyNonSlash(0))?
                    }
                    b'[' => {
                        if let Some((br, len)) = compile_bracket(&s[i..]) {
                            i += len;
                            self.one(Inst::Bracket(br, 0))?
                        } else {
                            i += 1;
                            self.one(Inst::Lit('[', 0))?
                        }
                    }
                    _ => {
                        let ch = s[i..].chars().next().unwrap();
                        i += ch.len_utf8();
                        self.one(Inst::Lit(ch, 0))?
                    }
                };
                if head.is_none() {
                    head = Some(st);
                } else {
                    self.patch(std::mem::take(&mut tails), st);
                }
                tails = nt;
            }
            if let Some(h) = head {
                Ok((h, tails))
            } else {
                self.one(Inst::Jump(0))
            }
        }
    }
}

pub mod filter {
    use super::unescape_glob;
    use crate::{
        error::{FsError, FsResult},
        glob::GlobPattern,
        path::path_prefix_match,
    };
    use std::sync::Arc;
    pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;
    #[derive(Clone)]
    pub enum WatchFilter {
        Patterns(Vec<String>),
        Predicate(FilterPredicate),
    }
    impl std::fmt::Debug for WatchFilter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(),
                Self::Predicate(_) => f.write_str("Predicate(<fn>)"),
            }
        }
    }
    pub enum CompiledWatchFilter {
        Patterns(FilterPredicate),
        Predicate(FilterPredicate),
    }
    impl CompiledWatchFilter {
        pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
            let p = create_filter(filter)?;
            Ok(match filter {
                WatchFilter::Patterns(_) => Self::Patterns(p),
                WatchFilter::Predicate(_) => Self::Predicate(p),
            })
        }
        pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
            match self {
                Self::Patterns(p) => p(rel, is_dir),
                Self::Predicate(p) => {
                    rel.match_indices('/').all(|(i, _)| p(&rel[..i], true)) && p(rel, is_dir)
                }
            }
        }
    }
    fn norm_rel(raw: &str) -> Option<Vec<&str>> {
        if raw.starts_with('/') {
            return None;
        }
        let mut segs = Vec::new();
        for s in raw.split('/') {
            if s == ".." {
                segs.pop()?;
            } else if !s.is_empty() && s != "." {
                segs.push(s);
            }
        }
        Some(segs)
    }
    fn matches_upward(pat: &GlobPattern, path: &str, min_len: usize) -> bool {
        let mut end = path.len();
        while end >= min_len {
            if pat.matches(&path[..end]) {
                return true;
            }
            match path[..end].rfind('/') {
                Some(pos) if pos > 0 && pos >= min_len => end = pos,
                _ => break,
            }
        }
        false
    }
    pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
        let entries = match filter {
            WatchFilter::Predicate(p) => return Ok(Arc::clone(p)),
            WatchFilter::Patterns(e) => e,
        };
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            let (neg, raw) = entry
                .strip_prefix('!')
                .map_or((false, entry.as_str()), |r| (true, r));
            let segs = norm_rel(raw).ok_or_else(|| {
                FsError::invalid_path(
                    None,
                    format!("filter entry {entry:?} leads outside the watched directory"),
                )
            })?;
            let (mut base, mut lit) = (Vec::new(), true);
            for seg in &segs {
                let (mut cs, mut meta) = (seg.chars(), false);
                while let Some(c) = cs.next() {
                    if (c == '\\' && cs.next().is_none()) || matches!(c, '*' | '?' | '[') {
                        meta = true;
                        break;
                    }
                }
                if meta {
                    lit = false;
                    break;
                }
                base.push(unescape_glob(seg));
            }
            rules.push((
                neg,
                base.join("/"),
                (!segs.is_empty() && !lit).then(|| GlobPattern::compile(&segs.join("/"))),
            ));
        }
        Ok(Arc::new(move |path: &str, is_dir: bool| {
            let best = rules
                .iter()
                .enumerate()
                .rev()
                .find_map(|(i, (_, base, pat))| {
                    (path_prefix_match(base, path)
                        && pat
                            .as_ref()
                            .is_none_or(|g| matches_upward(g, path, base.len())))
                    .then_some(i)
                });
            if best.is_some_and(|i| !rules[i].0) {
                return true;
            }
            is_dir
                && rules[best.map_or(0, |i| i + 1)..]
                    .iter()
                    .any(|(neg, base, _)| {
                        !neg && (path_prefix_match(base, path) || path_prefix_match(path, base))
                    })
        }))
    }
}
