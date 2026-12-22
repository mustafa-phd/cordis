use url::Url;

use crate::entry::{EntryRefData, EntryType, VersionedText, WriteOptions, WriteResult};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::fs::Fs;
use crate::path::{PathInput, assert_location, is_hierarchical, percent_decode_segment};
use crate::provider::{ByteStream, collect_stream};
use crate::slice::{SliceRange, append_slice};
use crate::walk::{GlobOptions, WalkOptions, WalkStream};

/// Input data accepted by [`FileRef::write`].
pub enum WriteSource {
    /// Retryable in-memory byte buffer.
    Bytes(Vec<u8>),
    /// Single-consumption byte stream.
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

/// Extract the decoded last path component of `url`.
pub(crate) fn entry_name(url: &Url) -> String {
    let trimmed = url.path().trim_end_matches('/');
    let raw = match trimmed.rfind('/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    };
    percent_decode_segment(raw, url).unwrap_or_else(|_| raw.to_owned())
}

/// A reference to an entry. Creating it performs no I/O.
#[derive(Clone)]
pub struct EntryRef {
    pub(crate) fs: Fs,
    pub(crate) url: Url,
}

impl EntryRef {
    /// Resolved URL of the referenced entry.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The `Fs` instance associated with this reference.
    pub fn fs(&self) -> &Fs {
        &self.fs
    }

    /// The decoded last name of the location.
    pub fn name(&self) -> String {
        entry_name(&self.url)
    }

    /// Serializable data snapshot of this reference.
    pub fn to_data(&self) -> EntryRefData {
        EntryRefData {
            url: self.url.clone(),
            name: self.name(),
            entry_type: None,
        }
    }

    /// Update permission bits (lower 12 bits of POSIX mode) for this entry.
    pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
        self.fs.set_permissions(self.url.clone(), mode).await
    }

    /// Update access and/or modification timestamps (in milliseconds since Unix epoch) for this entry.
    pub async fn set_times(&self, atime_ms: Option<i64>, mtime_ms: Option<i64>) -> FsResult<()> {
        self.fs
            .set_times(self.url.clone(), atime_ms, mtime_ms)
            .await
    }

    /// Truncate or zero-extend this entry if it is a regular file.
    pub async fn set_len(&self, size: u64) -> FsResult<()> {
        self.fs.set_len(self.url.clone(), size).await
    }
}

/// A reference to a file, or to a sliced range of its content. Creating it performs no I/O.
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

    /// Resolved URL of the file.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Decoded last name of the file.
    pub fn name(&self) -> String {
        entry_name(&self.url)
    }

    /// Returns a reference to a range of the content, with `Blob.slice()` semantics.
    pub fn slice(&self, start: Option<i64>, end: Option<i64>) -> Self {
        let from = start.unwrap_or(0);
        let existing = self.slices.as_deref().unwrap_or(&[]);
        let next = append_slice(existing, from, end);
        Self {
            fs: self.fs.clone(),
            url: self.url.clone(),
            slices: Some(next),
        }
    }

    /// Open a stream of the current content.
    pub fn stream(&self, if_match: Option<String>) -> FsResult<ByteStream> {
        let slices = self.slices.as_deref().unwrap_or(&[]);
        self.fs.read_stream(&self.url, slices, if_match)
    }

    /// Read the current content as raw bytes.
    pub async fn bytes(&self, if_match: Option<String>) -> FsResult<Vec<u8>> {
        let stream = self.stream(if_match)?;
        collect_stream(stream).await
    }

    /// Read the current content as UTF-8 text (stripping a leading UTF-8 BOM if present).
    pub async fn text(&self, if_match: Option<String>) -> FsResult<String> {
        let bytes = self.bytes(if_match).await?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_owned())
    }

    /// Read the current content as UTF-8 text (stripping a leading UTF-8 BOM if present)
    /// along with the version reported by the provider, if any.
    pub async fn text_with_version(&self, if_match: Option<String>) -> FsResult<VersionedText> {
        let slices = self.slices.as_deref().unwrap_or(&[]);
        self.fs
            .read_text_with_version_url(&self.url, slices, if_match)
            .await
    }

    /// Replace or create the content of the file.
    ///
    /// Writing to a sliced [`FileRef`] fails with [`FsErrorCode::InvalidPath`].
    pub async fn write(
        &self,
        data: impl Into<WriteSource>,
        options: WriteOptions,
    ) -> FsResult<WriteResult> {
        if self.slices.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(self.url.clone()),
                format!("cannot write a slice of {}", self.url),
            ));
        }
        self.fs.write_source(&self.url, data.into(), options).await
    }

    /// Append data to the end of the file, creating it if it does not exist.
    ///
    /// Appending to a sliced [`FileRef`] fails with [`FsErrorCode::InvalidPath`].
    pub async fn append(
        &self,
        data: impl Into<WriteSource>,
        mut options: WriteOptions,
    ) -> FsResult<WriteResult> {
        if self.slices.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(self.url.clone()),
                format!("cannot append to a slice of {}", self.url),
            ));
        }
        options.append = true;
        self.fs.write_source(&self.url, data.into(), options).await
    }

    /// Update permission bits (lower 12 bits of POSIX mode) for this file.
    pub async fn set_permissions(&self, mode: u32) -> FsResult<()> {
        self.fs.set_permissions(self.url.clone(), mode).await
    }

    /// Update access and/or modification timestamps (in milliseconds since Unix epoch) for this file.
    pub async fn set_times(&self, atime_ms: Option<i64>, mtime_ms: Option<i64>) -> FsResult<()> {
        self.fs
            .set_times(self.url.clone(), atime_ms, mtime_ms)
            .await
    }

    /// Truncate or zero-extend this file to `size` bytes.
    ///
    /// Calling this on a sliced [`FileRef`] fails with [`FsErrorCode::InvalidPath`].
    pub async fn set_len(&self, size: u64) -> FsResult<()> {
        if self.slices.is_some() {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(self.url.clone()),
                format!("cannot set_len on a slice of {}", self.url),
            ));
        }
        self.fs.set_len(self.url.clone(), size).await
    }
}

/// A reference to a directory. Its URL always ends with `/`.
#[derive(Clone)]
pub struct DirRef {
    pub(crate) fs: Fs,
    pub(crate) url: Url,
}

impl DirRef {
    pub(crate) fn new(fs: Fs, mut url: Url) -> FsResult<Self> {
        assert_location(&url)?;
        if !is_hierarchical(&url) {
            return Err(FsError::new(
                FsErrorCode::InvalidPath,
                Some(url.clone()),
                format!("expected a location with a hierarchical path, got {url}"),
            ));
        }
        if !url.path().ends_with('/') {
            let mut path = url.path().to_owned();
            path.push('/');
            url.set_path(&path);
        }
        Ok(Self { fs, url })
    }

    /// Resolved URL of the directory (always ending with `/`).
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Decoded last name of the directory.
    pub fn name(&self) -> String {
        entry_name(&self.url)
    }

    /// Create a reference to a child or relative directory.
    pub fn dir(&self, path: impl Into<PathInput>) -> FsResult<DirRef> {
        let resolved = self.fs.resolve_from(path, Some(&self.url))?;
        DirRef::new(self.fs.clone(), resolved)
    }

    /// Create a reference to a child or relative file.
    pub fn file(&self, path: impl Into<PathInput>) -> FsResult<FileRef> {
        let resolved = self.fs.resolve_from(path, Some(&self.url))?;
        Ok(FileRef::new(self.fs.clone(), resolved, None))
    }

    /// List the entries of this directory.
    pub async fn list(&self) -> FsResult<Vec<DirEntryRef>> {
        self.fs.list_dir(&self.url).await
    }

    /// Lazily stream nested entries below this directory.
    pub fn walk(&self, options: WalkOptions) -> FsResult<WalkStream> {
        self.fs.walk_dir(self.url.clone(), options)
    }

    /// Lazily stream entries matching glob patterns below this directory.
    pub fn glob(&self, options: GlobOptions) -> FsResult<WalkStream> {
        self.fs.glob_dir(self.url.clone(), options)
    }
}

/// An entry yielded by listing a directory, carrying its typed reference and [`EntryType`].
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
    /// Entry type at the time of listing (not following symlinks).
    pub fn entry_type(&self) -> EntryType {
        match self {
            Self::File(_) => EntryType::File,
            Self::Directory(_) => EntryType::Directory,
            Self::Other { entry_type, .. } => *entry_type,
        }
    }

    /// Resolved URL of this entry.
    pub fn url(&self) -> &Url {
        match self {
            Self::File(f) => f.url(),
            Self::Directory(d) => d.url(),
            Self::Other { entry, .. } => entry.url(),
        }
    }

    /// Decoded name of this entry.
    pub fn name(&self) -> String {
        match self {
            Self::File(f) => f.name(),
            Self::Directory(d) => d.name(),
            Self::Other { entry, .. } => entry.name(),
        }
    }

    /// Returns the inner [`FileRef`] if this entry is a file.
    pub fn as_file(&self) -> Option<&FileRef> {
        match self {
            Self::File(f) => Some(f),
            _ => None,
        }
    }

    /// Returns the inner [`DirRef`] if this entry is a directory.
    pub fn as_dir(&self) -> Option<&DirRef> {
        match self {
            Self::Directory(d) => Some(d),
            _ => None,
        }
    }

    /// Serializable data representation of this directory entry reference.
    pub fn to_data(&self) -> EntryRefData {
        EntryRefData {
            url: self.url().clone(),
            name: self.name(),
            entry_type: Some(self.entry_type()),
        }
    }
}

impl std::fmt::Debug for EntryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryRef")
            .field("url", &self.url.as_str())
            .finish()
    }
}

impl std::fmt::Debug for FileRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileRef")
            .field("url", &self.url.as_str())
            .field("slices", &self.slices)
            .finish()
    }
}

impl std::fmt::Debug for DirRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirRef")
            .field("url", &self.url.as_str())
            .finish()
    }
}

impl std::fmt::Debug for DirEntryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirEntryRef")
            .field("url", &self.url().as_str())
            .field("entry_type", &self.entry_type())
            .finish()
    }
}
