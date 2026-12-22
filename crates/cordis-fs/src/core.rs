pub mod error {
    use std::fmt;
    use std::sync::Arc;

    use serde::{Deserialize, Serialize};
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

        pub fn with_cause(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
            self.cause = Some(Arc::new(cause));
            self
        }

        pub fn with_shared_cause(
            mut self,
            cause: Arc<dyn std::error::Error + Send + Sync>,
        ) -> Self {
            self.cause = Some(cause);
            self
        }

        pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
            self.cause.as_deref()
        }

        pub fn not_supported(url: Option<Url>, message: impl Into<String>) -> Self {
            Self::new(FsErrorCode::NotSupported, url, message)
        }

        pub fn invalid_path(url: Option<Url>, message: impl Into<String>) -> Self {
            Self::new(FsErrorCode::InvalidPath, url, message)
        }

        pub fn intercept_denied(url: Option<Url>, message: impl Into<String>) -> Self {
            Self::new(FsErrorCode::InterceptDenied, url, message)
        }
    }

    impl PartialEq for FsError {
        fn eq(&self, other: &Self) -> bool {
            self.code == other.code && self.url == other.url && self.message == other.message
        }
    }
    impl Eq for FsError {}

    impl fmt::Display for FsError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match &self.url {
                Some(url) => write!(f, "FsError({}, {}): {}", self.code, url, self.message),
                None => write!(f, "FsError({}): {}", self.code, self.message),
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
    use serde::{Deserialize, Serialize};
    use url::Url;

    pub use cordis_package_sdk::fs::{DirEntry, EntryType, Stats};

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
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TransferOptions {
        pub exclusive: bool,
        pub atomic: bool,
        pub mode: Option<u32>,
        pub if_match: Option<String>,
        #[serde(default)]
        pub append: bool,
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
    pub struct ReadlinkResult {
        pub target: String,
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

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CopyOptions {
        pub recursive: bool,
        pub dereference: bool,
        pub exclusive: bool,
        pub atomic: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum AccessMode {
        Exists,
        Read,
        Write,
        Execute,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EntryRefData {
        pub url: Url,
        pub name: String,
        pub entry_type: Option<EntryType>,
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
    use url::Url;

    use crate::entry::{EntryType, Stats};
    use crate::error::{FsError, FsErrorCode, FsResult};

    pub fn match_version(
        url: &Url,
        stats: Option<&Stats>,
        if_match: &str,
        prefix: &str,
    ) -> FsResult<()> {
        let Some(stats) = stats else {
            return Err(FsError::new(
                FsErrorCode::VersionMismatch,
                Some(url.clone()),
                format!("expected a file of version {if_match:?} at {url}, found no entry"),
            ));
        };
        if stats.entry_type != EntryType::File {
            return Err(FsError::new(
                FsErrorCode::VersionMismatch,
                Some(url.clone()),
                format!(
                    "expected a file of version {if_match:?} at {url}, found a {:?}",
                    stats.entry_type
                ),
            ));
        }
        let Some(version) = stats.version.as_deref() else {
            return Err(FsError::new(
                FsErrorCode::Unknown,
                Some(url.clone()),
                format!("the provider mounted at {prefix} reports no version of the file at {url}"),
            ));
        };
        if version != if_match {
            return Err(FsError::new(
                FsErrorCode::VersionMismatch,
                Some(url.clone()),
                format!(
                    "expected a file of version {if_match:?} at {url}, found version {version:?}"
                ),
            ));
        }
        Ok(())
    }
}

pub mod path {
    use url::Url;

    use crate::error::{FsError, FsResult};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PathInput {
        Url(Url),
        Path(String),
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

    fn is_valid_scheme(bytes: &[u8]) -> bool {
        !bytes.is_empty()
            && bytes[0].is_ascii_alphabetic()
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    }

    pub fn is_url(path: &str) -> bool {
        let bytes = path.as_bytes();
        bytes
            .iter()
            .position(|&b| b == b':')
            .is_some_and(|colon| colon >= 2 && is_valid_scheme(&bytes[..colon]))
    }

    #[inline]
    pub fn is_scheme_only(s: &str) -> bool {
        s.strip_suffix(':')
            .is_some_and(|stem| is_valid_scheme(stem.as_bytes()))
    }

    fn is_drive_path(path: &str) -> bool {
        let b = path.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
    }

    pub fn encode_name(name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        for ch in name.chars() {
            let code = ch as u32;
            if code <= 0x20 || matches!(ch, '%' | '?' | '#' | '\\') {
                use std::fmt::Write as _;
                let _ = write!(out, "%{code:02X}");
            } else {
                out.push(ch);
            }
        }
        out
    }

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

    pub fn percent_decode_segment(segment: &str, url: &Url) -> FsResult<String> {
        decode_percent_strict(segment).ok_or_else(|| {
            FsError::invalid_path(
                Some(url.clone()),
                format!("invalid percent-encoding in {}", url.as_str()),
            )
        })
    }

    fn invalid(path: &PathInput, message: &str) -> FsError {
        FsError::invalid_path(None, format!("{message}, got {path:?}"))
    }

    fn to_base(base: &Url) -> FsResult<Url> {
        if !is_hierarchical(base) {
            return Err(FsError::invalid_path(
                Some(base.clone()),
                format!("expected a base URL with a hierarchical path, got {base}"),
            ));
        }
        let mut url = base.clone();
        url.set_query(None);
        url.set_fragment(None);
        if !url.path().ends_with('/') {
            let path = format!("{}/", url.path());
            url.set_path(&path);
        }
        Ok(url)
    }

    fn to_segments(names: &[&str], prefix: &str, base: &Url) -> Vec<String> {
        let mut segments: Vec<String> = Vec::new();
        for &name in names {
            if name.is_empty() || name == "." {
                continue;
            }
            let mut encoded = encode_name(name);
            let b = name.as_bytes();
            if base.scheme() == "file"
                && b.len() == 2
                && b[0].is_ascii_alphabetic()
                && b[1] == b'|'
                && (segments.is_empty() || segments.last().map(String::as_str) == Some(".."))
            {
                let mut joined = String::from(prefix);
                for seg in &segments {
                    joined.push_str(seg);
                    joined.push('/');
                }
                joined.push_str(name);
                if let Ok(url) = base.join(&joined)
                    && url.path() == format!("/{}:", &name[0..1])
                {
                    encoded = format!("{}%7C", &name[0..1]);
                }
            }
            segments.push(encoded);
        }
        segments
    }

    fn to_reference(mut path: &str, base: &Url) -> String {
        let bytes = path.as_bytes();
        let prefix = if bytes.len() >= 3
            && matches!(bytes[0], b'/' | b'\\')
            && matches!(bytes[1], b'/' | b'\\')
            && !matches!(bytes[2], b'/' | b'\\')
        {
            let rest = &path[2..];
            let host_end = rest.find(['/', '\\']).unwrap_or(rest.len());
            let host = &rest[..host_end];
            path = &rest[host_end..];
            format!("//{host}/")
        } else if is_drive_path(path) {
            if base.scheme() == "file" {
                "///".into()
            } else {
                "/".into()
            }
        } else if path.starts_with(['/', '\\']) {
            "/".into()
        } else {
            "./".into()
        };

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

    pub fn resolve_path(path: impl Into<PathInput>, base: Option<&Url>) -> FsResult<Url> {
        let input = path.into();
        match &input {
            PathInput::Url(url) => Ok(url.clone()),
            PathInput::Path(s) if is_url(s) => Url::parse(s).map_err(|err| {
                FsError::invalid_path(None, format!("expected a valid URL, got {s:?}"))
                    .with_cause(err)
            }),
            _ => {
                let base = base.ok_or_else(|| {
                    invalid(&input, "expected an absolute URL without a base URL")
                })?;
                if let PathInput::Segments(names) = &input
                    && names
                        .iter()
                        .any(|n| n.is_empty() || n == "." || n == ".." || n.contains('/'))
                {
                    return Err(invalid(&input, "expected names of entries"));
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
                    FsError::invalid_path(
                        None,
                        format!("expected a base URL with a hierarchical path, got {input:?}"),
                    )
                    .with_cause(err)
                })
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
                format!("expected a location without a query or fragment, got {href}"),
            ));
        }
        for segment in url.path().split('/') {
            if segment.to_ascii_lowercase().contains("%2f") {
                return Err(FsError::invalid_path(
                    Some(url.clone()),
                    format!("expected a location without an encoded separator, got {href}"),
                ));
            }
            percent_decode_segment(segment, url)?;
        }
        Ok(())
    }

    pub fn is_hierarchical(url: &Url) -> bool {
        !url.cannot_be_a_base()
    }
}

pub mod slice {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures_util::Stream;
    use serde::{Deserialize, Serialize};

    use crate::entry::ReadOptions;
    use crate::error::FsResult;
    use crate::provider::ByteStream;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SliceRange {
        pub start: Option<i64>,
        pub end: Option<i64>,
    }

    impl SliceRange {
        pub fn into_read_options(self) -> ReadOptions {
            ReadOptions {
                start: self.start,
                end: self.end,
                if_match: None,
            }
        }
    }

    fn max_length(slice: SliceRange) -> Option<u64> {
        let start = slice.start.unwrap_or(0);
        match slice.end {
            None => (start < 0).then(|| start.unsigned_abs()),
            Some(end) if start >= 0 => (end >= 0).then(|| (end - start).max(0) as u64),
            Some(end) if end < 0 => Some(end.saturating_sub(start).max(0) as u64),
            Some(end) => Some(start.unsigned_abs().min(end as u64)),
        }
    }

    fn make_range(start: i64, end: Option<i64>) -> SliceRange {
        SliceRange {
            start: (start != 0).then_some(start),
            end,
        }
    }

    fn merge(first: SliceRange, start: i64, end: Option<i64>) -> Option<SliceRange> {
        let from = first.start.unwrap_or(0);
        let to = first.end;
        if from >= 0 && start >= 0 {
            if to.unwrap_or(0) >= 0 && end.unwrap_or(0) >= 0 {
                let limit = to.unwrap_or(i64::MAX);
                let new_start = from.saturating_add(start).min(limit);
                let new_end = match end {
                    None => to,
                    Some(e) => Some(from.saturating_add(e).min(limit)),
                };
                return Some(make_range(new_start, new_end));
            }
            if to.unwrap_or(0) <= 0 && end.unwrap_or(0) <= 0 {
                let suffix = to.unwrap_or(0).saturating_add(end.unwrap_or(0));
                return Some(make_range(from.saturating_add(start), Some(suffix)));
            }
        }
        if from < 0 && start < 0 && to.is_none() && end.is_none() {
            return Some(make_range(from.max(start), None));
        }
        None
    }

    pub fn append_slice(slices: &[SliceRange], start: i64, end: Option<i64>) -> Vec<SliceRange> {
        if start == 0 && end.is_none() {
            return slices.to_vec();
        }
        let next = make_range(start, end);
        let last = slices.last().copied();
        let available = last.and_then(max_length);
        let past_end = start >= 0 && available.is_some_and(|avail| (start as u64) >= avail);
        if max_length(next) == Some(0) || available == Some(0) || past_end {
            return vec![SliceRange {
                start: None,
                end: Some(0),
            }];
        }
        if let Some(last_slice) = last
            && let Some(merged) = merge(last_slice, start, end)
        {
            let mut out = slices[..slices.len() - 1].to_vec();
            out.push(merged);
            return out;
        }
        let mut out = slices.to_vec();
        out.push(next);
        out
    }

    fn offset(index: i64, size: u64) -> u64 {
        if index < 0 {
            size.saturating_sub(index.unsigned_abs())
        } else {
            (index as u64).min(size)
        }
    }

    pub fn resolve_slices(slices: &[SliceRange], size: u64) -> SliceRange {
        let (mut start, mut length) = (0u64, size);
        for &slice in slices {
            let from = offset(slice.start.unwrap_or(0), length);
            let to = slice.end.map_or(length, |e| offset(e, length));
            start = start.saturating_add(from);
            length = to.saturating_sub(from);
        }
        make_range(
            start.min(i64::MAX as u64) as i64,
            Some(start.saturating_add(length).min(i64::MAX as u64) as i64),
        )
    }

    #[derive(Default)]
    struct ByteQueue {
        chunks: VecDeque<Vec<u8>>,
        length: usize,
    }

    impl ByteQueue {
        fn retain_last(
            &mut self,
            bytes: &[u8],
            capacity: usize,
            mut emit: Option<&mut Vec<Vec<u8>>>,
        ) {
            let excess = self
                .length
                .saturating_add(bytes.len())
                .saturating_sub(capacity);
            let prefix = excess.saturating_sub(self.length);
            self.drain(excess, emit.as_deref_mut());
            if prefix > 0
                && let Some(out) = emit
            {
                out.push(bytes[..prefix].to_vec());
            }
            if prefix < bytes.len() {
                let tail = bytes[prefix..].to_vec();
                self.length += tail.len();
                self.chunks.push_back(tail);
            }
        }

        fn drain(&mut self, mut count: usize, mut out: Option<&mut Vec<Vec<u8>>>) {
            while count > 0 {
                let Some(mut front) = self.chunks.pop_front() else {
                    break;
                };
                if count < front.len() {
                    let rest = front.split_off(count);
                    if let Some(ref mut vec) = out {
                        vec.push(front);
                    }
                    self.chunks.push_front(rest);
                    self.length -= count;
                    break;
                }
                let len = front.len();
                if let Some(ref mut vec) = out {
                    vec.push(front);
                }
                self.length -= len;
                count -= len;
            }
        }
    }

    struct SlicedStream {
        source: ByteStream,
        start: i64,
        end: Option<i64>,
        absolute_end: Option<u64>,
        limit: Option<u64>,
        size: u64,
        tail: ByteQueue,
        pending: VecDeque<Vec<u8>>,
        finished: bool,
    }

    impl Stream for SlicedStream {
        type Item = FsResult<Vec<u8>>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.as_mut().get_mut();
            loop {
                if let Some(chunk) = this.pending.pop_front() {
                    if !chunk.is_empty() {
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                    continue;
                }
                if this.finished {
                    return Poll::Ready(None);
                }
                match this.source.as_mut().poll_next(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Err(err))) => {
                        this.finished = true;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(None) => {
                        this.finished = true;
                        if this.start < 0 {
                            let end_off = this.end.map_or(this.size, |e| offset(e, this.size));
                            let drain_len =
                                end_off.saturating_sub(offset(this.start, this.size)) as usize;
                            let mut out = Vec::new();
                            this.tail.drain(drain_len, Some(&mut out));
                            this.pending.extend(out);
                        }
                    }
                    Poll::Ready(Some(Ok(chunk))) => {
                        let position = this.size;
                        this.size = this.size.saturating_add(chunk.len() as u64);
                        let from = if this.start > 0 {
                            (this.start as u64)
                                .saturating_sub(position)
                                .min(chunk.len() as u64) as usize
                        } else {
                            0
                        };
                        let to_abs = this.absolute_end.map_or(this.size, |ae| this.size.min(ae));
                        let to_rel =
                            to_abs.saturating_sub(position).min(chunk.len() as u64) as usize;
                        let slice = if from < to_rel {
                            &chunk[from..to_rel]
                        } else {
                            &[]
                        };
                        let keep = if this.start < 0 {
                            to_abs.saturating_sub(offset(this.start, this.size)) as usize
                        } else {
                            this.end
                                .filter(|&e| e < 0)
                                .map_or(0, |e| e.unsigned_abs() as usize)
                        };
                        if this.start >= 0 {
                            let mut out = Vec::new();
                            this.tail.retain_last(slice, keep, Some(&mut out));
                            this.pending.extend(out);
                        } else {
                            this.tail.retain_last(slice, keep, None);
                        }
                        if this.limit.is_some_and(|lim| this.size >= lim) {
                            this.finished = true;
                        }
                    }
                }
            }
        }
    }

    pub fn slice_stream(source: ByteStream, slice: SliceRange) -> ByteStream {
        let start = slice.start.unwrap_or(0);
        let end = slice.end;
        let absolute_end = end.and_then(|e| (e >= 0).then_some(e as u64));
        let limit = absolute_end.map(|ae| {
            if start < 0 {
                ae.saturating_add(start.unsigned_abs())
            } else {
                ae
            }
        });
        Box::pin(SlicedStream {
            source,
            start,
            end,
            absolute_end,
            limit,
            size: 0,
            tail: ByteQueue::default(),
            pending: VecDeque::new(),
            finished: false,
        })
    }
}

pub mod write {
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    use url::Url;

    use crate::entry::{EntryType, Stats, TransferOptions};
    use crate::error::{FsError, FsErrorCode, FsResult};
    use crate::path::{is_hierarchical, percent_decode_segment};
    use crate::provider::{FsProvider, empty_stream};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    pub fn is_temporary_file(name: &str) -> bool {
        let b = name.as_bytes();
        b.len() == 24
            && name[..8].eq_ignore_ascii_case(".cordis-")
            && name[20..].eq_ignore_ascii_case(".tmp")
            && b[8..20].iter().all(u8::is_ascii_hexdigit)
    }

    pub(crate) fn random_u48() -> u64 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.finish() & ((1u64 << 48) - 1)
    }

    pub fn temporary_url(url: &Url, occupied: Option<&Url>) -> FsResult<Url> {
        let path = url.path();
        let raw_leaf = path.rsplit('/').next().unwrap_or(path);
        let leaf = percent_decode_segment(raw_leaf, url)
            .unwrap_or_else(|_| raw_leaf.to_owned())
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();

        let mut id = random_u48();
        loop {
            let name = format!(".cordis-{id:012x}.tmp");
            let candidate = url.join(&name).map_err(|err| {
                FsError::not_supported(
                    Some(url.clone()),
                    format!("cannot stage a file beside {url}"),
                )
                .with_cause(err)
            })?;
            if name != leaf && occupied.is_none_or(|o| o.as_str() != candidate.as_str()) {
                return Ok(candidate);
            }
            id = (id + 1) & ((1u64 << 48) - 1);
        }
    }

    #[derive(Default)]
    pub struct Attempts {
        pub retried: bool,
    }

    pub async fn create_temporary<F, Fut>(
        dest: &Url,
        owns: &(impl Fn(&Url) -> bool + ?Sized),
        mut create: F,
        attempts: &mut Attempts,
    ) -> FsResult<Url>
    where
        F: FnMut(Url) -> Fut,
        Fut: Future<Output = FsResult<()>>,
    {
        let mut url = temporary_url(dest, None)?;
        loop {
            if !owns(&url) {
                return Err(FsError::not_supported(
                    Some(dest.clone()),
                    format!("cannot stage a file in the mount of {dest}"),
                ));
            }
            match create(url.clone()).await {
                Ok(()) => return Ok(url),
                Err(err) => {
                    let same = err.url.as_ref().is_some_and(|u| u.as_str() == url.as_str());
                    if attempts.retried || err.code != FsErrorCode::AlreadyExists || !same {
                        return Err(err);
                    }
                    attempts.retried = true;
                    url = temporary_url(dest, Some(&url))?;
                }
            }
        }
    }

    pub struct Reservation {
        pub url: Url,
        pub mode: Option<u32>,
    }

    async fn create_empty_temp(
        dest: &Url,
        provider: &dyn FsProvider,
        owns: &(impl Fn(&Url) -> bool + ?Sized),
        private_mode: Option<u32>,
        attempts: &mut Attempts,
    ) -> FsResult<Url> {
        create_temporary(
            dest,
            owns,
            |candidate| {
                let opts = TransferOptions {
                    exclusive: true,
                    mode: private_mode,
                    ..Default::default()
                };
                async move {
                    provider.write(candidate, empty_stream(), opts).await?;
                    Ok(())
                }
            },
            attempts,
        )
        .await
    }

    pub async fn reserve_file(
        dest: &Url,
        provider: &dyn FsProvider,
        owns: &(impl Fn(&Url) -> bool + ?Sized),
        mode: Option<u32>,
    ) -> FsResult<Reservation> {
        let mut attempts = Attempts::default();
        let mut url =
            create_empty_temp(dest, provider, owns, mode.map(|_| 0o600), &mut attempts).await?;

        if mode.is_some() || !provider.supported_ops().stat {
            return Ok(Reservation { url, mode });
        }
        let Some(stats) = provider.stat(url.clone(), false).await.ok() else {
            return Ok(Reservation { url, mode });
        };
        let Some(default_mode) = stats.mode else {
            return Ok(Reservation { url, mode });
        };
        if (default_mode & 0o200) != 0 {
            return Ok(Reservation { url, mode });
        }

        if let Err(err) = provider.remove(url.clone(), false).await {
            if err.code != FsErrorCode::NotFound {
                let mut retained = matches!(
                    err.code,
                    FsErrorCode::Busy
                        | FsErrorCode::PermissionDenied
                        | FsErrorCode::InterceptDenied
                );
                if stats.ino.is_some()
                    && let Ok(entry) = provider.stat(url.clone(), false).await
                {
                    retained = entry.ino == stats.ino && entry.dev == stats.dev;
                }
                if retained {
                    let _ = provider.remove(url.clone(), false).await;
                }
            }
            return Err(err);
        }

        url = create_empty_temp(dest, provider, owns, Some(0o600), &mut attempts).await?;
        Ok(Reservation {
            url,
            mode: Some(default_mode),
        })
    }

    async fn lstat(url: &Url, provider: &dyn FsProvider) -> FsResult<Option<Stats>> {
        if !provider.supported_ops().stat {
            return Ok(None);
        }
        match provider.stat(url.clone(), false).await {
            Ok(stats) => Ok(Some(stats)),
            Err(err) if err.code == FsErrorCode::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub struct FileTarget {
        pub url: Url,
        pub stats: Option<Stats>,
    }

    pub async fn file_target(
        url: &Url,
        prefix: &str,
        provider: &dyn FsProvider,
        owns: &(impl Fn(&Url) -> bool + ?Sized),
        staged: bool,
    ) -> FsResult<FileTarget> {
        let assert_stageable = |dest: &Url| -> FsResult<()> {
            if staged && !is_hierarchical(dest) {
                return Err(FsError::not_supported(
                    Some(url.clone()),
                    format!("cannot stage a file beside {dest}"),
                ));
            }
            Ok(())
        };

        if is_hierarchical(url) && url.path().ends_with('/') {
            return Ok(FileTarget {
                url: url.clone(),
                stats: None,
            });
        }

        let ops = provider.supported_ops();
        if !ops.realpath {
            assert_stageable(url)?;
            return Ok(FileTarget {
                url: url.clone(),
                stats: lstat(url, provider).await?,
            });
        }

        let at_path = !prefix.is_empty() && !prefix.ends_with(':');
        let boundary = is_hierarchical(url)
            .then(|| {
                if at_path {
                    Some(prefix.to_owned())
                } else {
                    url.join("/").ok().map(|u| u.to_string())
                }
            })
            .flatten();
        let parents = boundary
            .as_deref()
            .is_some_and(|b| url.as_str().len() > b.len() && url.as_str()[b.len()..].contains('/'));

        if !(parents && !prefix.is_empty()) && ops.stat {
            let stats = lstat(url, provider).await?;
            if stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Symlink) {
                assert_stageable(url)?;
                return Ok(FileTarget {
                    url: url.clone(),
                    stats,
                });
            }
        }

        let mut dest = provider.realpath(url.clone()).await?.url;
        if !owns(&dest)
            && at_path
            && let Ok(prefix_url) = Url::parse(prefix)
            && prefix_url.path() != "/"
        {
            let base_resolved = provider.realpath(prefix_url).await?.url;
            let base = base_resolved.as_str().trim_end_matches('/');
            if dest.as_str() == base {
                if let Ok(u) = Url::parse(prefix) {
                    dest = u;
                }
            } else if let Some(rest) = dest
                .as_str()
                .strip_prefix(base)
                .and_then(|s| s.strip_prefix('/'))
                && let Ok(u) = Url::parse(&format!("{prefix}{rest}"))
            {
                dest = u;
            }
        }

        if !owns(&dest) {
            return Err(FsError::new(
                FsErrorCode::CrossesDevices,
                Some(url.clone()),
                format!("cannot write through {url} into another mount at {dest}"),
            ));
        }

        if is_hierarchical(&dest) && dest.path().ends_with('/') {
            return Ok(FileTarget {
                url: dest,
                stats: None,
            });
        }

        assert_stageable(&dest)?;
        let stats = lstat(&dest, provider).await?;
        Ok(FileTarget { url: dest, stats })
    }
}

pub mod provider {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use futures_util::{Stream, StreamExt, stream};
    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::entry::{
        AccessMode, DirEntry, ReadOptions, ReadlinkResult, RealpathResult, ResolveAndStatResult,
        Stats, TransferOptions, WriteResult,
    };
    use crate::error::{FsError, FsErrorCode, FsResult};
    use crate::fs::{append_encoded_segments, is_root_path, split_parent_leaf};
    use crate::path::is_hierarchical;
    use crate::watcher::{WatchDisposer, Watcher};

    pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
    pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;
    pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;

    pub fn empty_stream() -> ByteStream {
        Box::pin(stream::empty())
    }

    pub fn bytes_stream(bytes: Vec<u8>) -> ByteStream {
        if bytes.is_empty() {
            empty_stream()
        } else {
            Box::pin(stream::once(async move { Ok(bytes) }))
        }
    }

    pub async fn collect_stream(mut stream: ByteStream) -> FsResult<Vec<u8>> {
        let mut chunks = Vec::new();
        let mut total = 0usize;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            total += bytes.len();
            chunks.push(bytes);
        }
        if chunks.len() == 1 {
            return Ok(chunks.pop().unwrap_or_default());
        }
        let mut out = Vec::with_capacity(total);
        for chunk in chunks {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn collect_stream_bounded(
        mut stream: ByteStream,
        max_bytes: usize,
        url: Option<&Url>,
    ) -> FsResult<Vec<u8>> {
        let mut chunks = Vec::new();
        let mut total = 0usize;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            if bytes.is_empty() {
                continue;
            }
            let next_total = total.checked_add(bytes.len()).ok_or_else(|| {
                FsError::new(
                    FsErrorCode::Unknown,
                    url.cloned(),
                    format!("payload size exceeds max_file_bytes limit of {max_bytes}"),
                )
            })?;
            if next_total > max_bytes {
                return Err(FsError::new(
                    FsErrorCode::Unknown,
                    url.cloned(),
                    format!(
                        "payload size {next_total} exceeds max_file_bytes limit of {max_bytes}"
                    ),
                ));
            }
            total = next_total;
            chunks.push(bytes);
        }
        if chunks.len() == 1 {
            return Ok(chunks.pop().unwrap_or_default());
        }
        let mut out = Vec::new();
        out.try_reserve_exact(total).map_err(|err| {
            FsError::new(
                FsErrorCode::Unknown,
                url.cloned(),
                format!("failed to allocate {total} bytes for stream buffer: {err}"),
            )
        })?;
        for chunk in chunks {
            out.extend_from_slice(&chunk);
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
        pub access: bool,
        pub rename: bool,
        pub remove: bool,
        pub stat: bool,
        pub readdir: bool,
        pub mkdir: bool,
        pub copy: bool,
        pub symlink: bool,
        pub readlink: bool,
        pub realpath: bool,
        pub watch: bool,
        #[serde(default)]
        pub set_permissions: bool,
        #[serde(default)]
        pub set_times: bool,
        #[serde(default)]
        pub set_len: bool,
    }

    impl SupportedOps {
        pub const ALL: Self = Self {
            read: true,
            write: true,
            access: true,
            rename: true,
            remove: true,
            stat: true,
            readdir: true,
            mkdir: true,
            copy: true,
            symlink: true,
            readlink: true,
            realpath: true,
            watch: true,
            set_permissions: true,
            set_times: true,
            set_len: true,
        };

        pub const WITHOUT_SYMLINKS: Self = Self {
            symlink: false,
            readlink: false,
            realpath: false,
            ..Self::ALL
        };
    }

    fn unsupported<T: Send + 'static>(
        url: Url,
        op: &'static str,
    ) -> BoxFuture<'static, FsResult<T>> {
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
        fn read(&self, url: Url, _options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            unsupported(url, "read")
        }
        fn write(
            &self,
            url: Url,
            _body: ByteStream,
            _options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            unsupported(url, "write")
        }
        fn access(&self, url: Url, _mode: AccessMode) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "access")
        }
        fn rename(&self, src: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
            unsupported(src, "rename")
        }
        fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "remove")
        }
        fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            unsupported(url, "stat")
        }
        fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
            unsupported(url, "readdir")
        }
        fn mkdir(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "mkdir")
        }
        fn copy(
            &self,
            src: Url,
            _dest: Url,
            _exclusive: bool,
            _atomic: bool,
        ) -> BoxFuture<'_, FsResult<()>> {
            unsupported(src, "copy")
        }
        fn symlink(&self, _target: String, url: Url) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "symlink")
        }
        fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<ReadlinkResult>> {
            unsupported(url, "readlink")
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            unsupported(url, "realpath")
        }
        fn resolve_and_stat(
            &self,
            url: Url,
            follow: bool,
        ) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
            Box::pin(async move {
                let follow_leaf = follow
                    || (is_hierarchical(&url) && !is_root_path(&url) && url.path().ends_with('/'));
                let canonical = if self.supported_ops().realpath {
                    if follow_leaf {
                        self.realpath(url).await?.url
                    } else if let Some((parent, leaf, trailing_slash)) = split_parent_leaf(&url) {
                        let canon_parent = self.realpath(parent).await?.url;
                        append_encoded_segments(&canon_parent, &[leaf], trailing_slash)
                    } else {
                        self.realpath(url).await?.url
                    }
                } else {
                    url
                };
                let stats = self.stat(canonical.clone(), follow).await?;
                Ok(ResolveAndStatResult {
                    url: canonical,
                    stats,
                })
            })
        }
        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            Err(FsError::not_supported(
                Some(watcher.url().clone()),
                "provider does not support watch()",
            ))
        }
        fn set_permissions(&self, url: Url, _mode: u32) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "set_permissions")
        }
        fn set_times(
            &self,
            url: Url,
            _atime_ms: Option<i64>,
            _mtime_ms: Option<i64>,
        ) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "set_times")
        }
        fn set_len(&self, url: Url, _size: u64) -> BoxFuture<'_, FsResult<()>> {
            unsupported(url, "set_len")
        }
        fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> {
            None
        }
    }
}

pub mod ref_ {
    use std::fmt;

    use url::Url;

    use crate::entry::{EntryRefData, EntryType, VersionedText, WriteOptions, WriteResult};
    use crate::error::{FsError, FsResult};
    use crate::fs::Fs;
    use crate::path::{PathInput, assert_location, is_hierarchical, percent_decode_segment};
    use crate::provider::{ByteStream, collect_stream};
    use crate::slice::{SliceRange, append_slice};
    use crate::walk::{GlobOptions, WalkOptions, WalkStream};

    pub enum WriteSource {
        Bytes(Vec<u8>),
        Stream(ByteStream),
    }

    impl From<Vec<u8>> for WriteSource {
        fn from(bytes: Vec<u8>) -> Self {
            Self::Bytes(bytes)
        }
    }
    impl From<&[u8]> for WriteSource {
        fn from(bytes: &[u8]) -> Self {
            Self::Bytes(bytes.to_vec())
        }
    }
    impl From<String> for WriteSource {
        fn from(text: String) -> Self {
            Self::Bytes(text.into_bytes())
        }
    }
    impl From<&str> for WriteSource {
        fn from(text: &str) -> Self {
            Self::Bytes(text.as_bytes().to_vec())
        }
    }
    impl From<ByteStream> for WriteSource {
        fn from(stream: ByteStream) -> Self {
            Self::Stream(stream)
        }
    }

    pub(crate) fn entry_name(url: &Url) -> String {
        let trimmed = url.path().trim_end_matches('/');
        let raw = trimmed.rsplit('/').next().unwrap_or(trimmed);
        percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
    }

    #[derive(Clone)]
    pub struct EntryRef {
        pub(crate) fs: Fs,
        pub(crate) url: Url,
    }

    impl EntryRef {
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn fs(&self) -> &Fs {
            &self.fs
        }
        pub fn name(&self) -> String {
            entry_name(&self.url)
        }
        pub fn to_data(&self) -> EntryRefData {
            EntryRefData {
                url: self.url.clone(),
                name: self.name(),
                entry_type: None,
            }
        }
        pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
            self.fs.set_permissions(self.url.clone(), mode).await
        }
        pub async fn set_times(
            &self,
            atime_ms: Option<i64>,
            mtime_ms: Option<i64>,
        ) -> FsResult<()> {
            self.fs
                .set_times(self.url.clone(), atime_ms, mtime_ms)
                .await
        }
        pub async fn set_len(&self, size: u64) -> FsResult<()> {
            self.fs.set_len(self.url.clone(), size).await
        }
    }

    #[derive(Clone)]
    pub struct FileRef {
        pub(crate) fs: Fs,
        pub(crate) url: Url,
        pub(crate) slices: Option<Vec<SliceRange>>,
    }

    impl FileRef {
        pub(crate) fn new(fs: Fs, url: Url, slices: Option<Vec<SliceRange>>) -> Self {
            Self { fs, url, slices }
        }
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn name(&self) -> String {
            entry_name(&self.url)
        }
        pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
            let next = append_slice(
                self.slices.as_deref().unwrap_or(&[]),
                start.unwrap_or(0),
                end,
            );
            Self {
                fs: self.fs.clone(),
                url: self.url.clone(),
                slices: Some(next),
            }
        }
        pub fn stream(&self, if_match: Option<String>) -> FsResult<ByteStream> {
            self.fs
                .read_stream(&self.url, self.slices.as_deref().unwrap_or(&[]), if_match)
        }
        pub async fn bytes(&self, if_match: Option<String>) -> FsResult<Vec<u8>> {
            collect_stream(self.stream(if_match)?).await
        }
        pub async fn text(&self, if_match: Option<String>) -> FsResult<String> {
            let bytes = self.bytes(if_match).await?;
            let text = String::from_utf8_lossy(&bytes);
            Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_owned())
        }
        pub async fn text_with_version(&self, if_match: Option<String>) -> FsResult<VersionedText> {
            self.fs
                .read_text_with_version_url(
                    &self.url,
                    self.slices.as_deref().unwrap_or(&[]),
                    if_match,
                )
                .await
        }
        fn reject_slice(&self, action: &str) -> FsResult<()> {
            if self.slices.is_some() {
                return Err(FsError::invalid_path(
                    Some(self.url.clone()),
                    format!("cannot {action} a slice of {}", self.url),
                ));
            }
            Ok(())
        }
        pub async fn write(
            &self,
            data: impl Into<WriteSource>,
            options: WriteOptions,
        ) -> FsResult<WriteResult> {
            self.reject_slice("write")?;
            self.fs.write_source(&self.url, data.into(), options).await
        }
        pub async fn append(
            &self,
            data: impl Into<WriteSource>,
            mut options: WriteOptions,
        ) -> FsResult<WriteResult> {
            self.reject_slice("append to")?;
            options.append = true;
            self.fs.write_source(&self.url, data.into(), options).await
        }
        pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
            self.fs.set_permissions(self.url.clone(), mode).await
        }
        pub async fn set_times(
            &self,
            atime_ms: Option<i64>,
            mtime_ms: Option<i64>,
        ) -> FsResult<()> {
            self.fs
                .set_times(self.url.clone(), atime_ms, mtime_ms)
                .await
        }
        pub async fn set_len(&self, size: u64) -> FsResult<()> {
            self.reject_slice("set_len on")?;
            self.fs.set_len(self.url.clone(), size).await
        }
    }

    #[derive(Clone)]
    pub struct DirRef {
        pub(crate) fs: Fs,
        pub(crate) url: Url,
    }

    impl DirRef {
        pub(crate) fn new(fs: Fs, mut url: Url) -> FsResult<Self> {
            assert_location(&url)?;
            if !is_hierarchical(&url) {
                return Err(FsError::invalid_path(
                    Some(url.clone()),
                    format!("expected a location with a hierarchical path, got {url}"),
                ));
            }
            if !url.path().ends_with('/') {
                let path = format!("{}/", url.path());
                url.set_path(&path);
            }
            Ok(Self { fs, url })
        }
        pub fn url(&self) -> &Url {
            &self.url
        }
        pub fn name(&self) -> String {
            entry_name(&self.url)
        }
        pub fn dir(&self, path: impl Into<PathInput>) -> FsResult<DirRef> {
            let resolved = self.fs.resolve_from(path, Some(&self.url))?;
            DirRef::new(self.fs.clone(), resolved)
        }
        pub fn file(&self, path: impl Into<PathInput>) -> FsResult<FileRef> {
            let resolved = self.fs.resolve_from(path, Some(&self.url))?;
            Ok(FileRef::new(self.fs.clone(), resolved, None))
        }
        pub async fn list(&self) -> FsResult<Vec<DirEntryRef>> {
            self.fs.list_dir(&self.url).await
        }
        pub fn walk(&self, options: WalkOptions) -> FsResult<WalkStream> {
            self.fs.walk_dir(self.url.clone(), options)
        }
        pub fn glob(&self, options: GlobOptions) -> FsResult<WalkStream> {
            self.fs.glob_dir(self.url.clone(), options)
        }
    }

    #[derive(Clone)]
    pub enum DirEntryRef {
        File(FileRef),
        Directory(DirRef),
        Other {
            entry: EntryRef,
            entry_type: EntryType,
        },
    }

    impl DirEntryRef {
        pub fn entry_type(&self) -> EntryType {
            match self {
                Self::File(_) => EntryType::File,
                Self::Directory(_) => EntryType::Directory,
                Self::Other { entry_type, .. } => *entry_type,
            }
        }
        pub fn url(&self) -> &Url {
            match self {
                Self::File(f) => f.url(),
                Self::Directory(d) => d.url(),
                Self::Other { entry, .. } => entry.url(),
            }
        }
        pub fn name(&self) -> String {
            match self {
                Self::File(f) => f.name(),
                Self::Directory(d) => d.name(),
                Self::Other { entry, .. } => entry.name(),
            }
        }
        pub fn as_file(&self) -> Option<&FileRef> {
            match self {
                Self::File(f) => Some(f),
                _ => None,
            }
        }
        pub fn as_dir(&self) -> Option<&DirRef> {
            match self {
                Self::Directory(d) => Some(d),
                _ => None,
            }
        }
        pub fn to_data(&self) -> EntryRefData {
            EntryRefData {
                url: self.url().clone(),
                name: self.name(),
                entry_type: Some(self.entry_type()),
            }
        }
    }

    impl fmt::Debug for EntryRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("EntryRef")
                .field("url", &self.url.as_str())
                .finish()
        }
    }
    impl fmt::Debug for FileRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("FileRef")
                .field("url", &self.url.as_str())
                .field("slices", &self.slices)
                .finish()
        }
    }
    impl fmt::Debug for DirRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DirRef")
                .field("url", &self.url.as_str())
                .finish()
        }
    }
    impl fmt::Debug for DirEntryRef {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DirEntryRef")
                .field("url", &self.url().as_str())
                .field("entry_type", &self.entry_type())
                .finish()
        }
    }
}
