//! In-memory temporary file that transparently spills over to a secure
//! anonymous file on disk once written data exceeds `max_size`.

use super::ops::open_anon_temp_in_dir;
use cordis_integrity::fs_confinement::open_ambient_dir;
use std::{
  borrow::Cow,
  fs::File,
  io::{self, Cursor, IoSlice, IoSliceMut, Read, Seek, SeekFrom, Write},
  path::{Path, PathBuf},
};

/// Backing storage for [`SpooledTempFile`].
#[derive(Debug)]
pub enum SpooledData {
  /// Data is currently buffered in memory.
  InMemory(Cursor<Vec<u8>>),
  /// Data has spilled over to an anonymous temporary file on disk.
  OnDisk(File),
}

/// A synchronous temporary file that buffers data in memory up to `max_size`
/// bytes and transparently spills over to a secure, automatically cleaned-up
/// anonymous file on disk when writes or [`set_len`](Self::set_len) exceed
/// `max_size`.
#[derive(Debug)]
pub struct SpooledTempFile {
  max_size: usize,
  dir: Option<PathBuf>,
  inner: SpooledData,
}

impl SpooledTempFile {
  /// Creates a new `SpooledTempFile` that stays in memory up to `max_size`
  /// bytes before spilling over to `std::env::temp_dir()`.
  pub fn new(max_size: usize) -> Self {
    Self { max_size, dir: None, inner: SpooledData::InMemory(Cursor::new(Vec::new())) }
  }

  /// Creates a new `SpooledTempFile` that stays in memory up to `max_size`
  /// bytes before spilling over to `dir`.
  pub fn new_in(max_size: usize, dir: impl AsRef<Path>) -> Self {
    Self { max_size, dir: Some(dir.as_ref().to_path_buf()), inner: SpooledData::InMemory(Cursor::new(Vec::new())) }
  }

  /// Returns the configured in-memory byte threshold before spillover.
  pub fn max_size(&self) -> usize {
    self.max_size
  }

  /// Returns `true` if the backing storage has rolled over to disk.
  pub fn is_rolled(&self) -> bool {
    matches!(self.inner, SpooledData::OnDisk(_))
  }

  /// Borrows the underlying [`SpooledData`].
  pub fn inner(&self) -> &SpooledData {
    &self.inner
  }

  /// Consumes this handle and returns its underlying [`SpooledData`].
  pub fn into_inner(self) -> SpooledData {
    self.inner
  }

  /// Explicitly rolls the backing storage from memory to an anonymous
  /// temporary file on disk. No-op if already rolled.
  ///
  /// Preserves both buffered contents and the current seek position. If
  /// creating or populating the disk file fails, the in-memory state is left
  /// untouched.
  pub fn roll(&mut self) -> io::Result<()> {
    let SpooledData::InMemory(cursor) = &self.inner else {
      return Ok(());
    };
    let dir_path: Cow<'_, Path> = match &self.dir {
      Some(d) => Cow::Borrowed(d.as_path()),
      None => Cow::Owned(std::env::temp_dir()),
    };
    let cap_dir = open_ambient_dir(&dir_path)?;
    let mut file = open_anon_temp_in_dir(&cap_dir, 0o600)?;
    let buf = cursor.get_ref();
    if !buf.is_empty() {
      file.write_all(buf)?;
    }
    let pos = cursor.position();
    if pos != buf.len() as u64 {
      file.seek(SeekFrom::Start(pos))?;
    }
    self.inner = SpooledData::OnDisk(file);
    Ok(())
  }

  /// Truncates or extends the file to `size` bytes without changing the
  /// current seek position.
  ///
  /// If currently in memory and `size` exceeds `max_size`, transparently rolls
  /// over to disk first.
  pub fn set_len(&mut self, size: u64) -> io::Result<()> {
    if !self.is_rolled() && size > self.max_size as u64 {
      self.roll()?;
    }
    match &mut self.inner {
      SpooledData::InMemory(cursor) => {
        cursor.get_mut().resize(size as usize, 0);
        Ok(())
      }
      SpooledData::OnDisk(file) => file.set_len(size),
    }
  }

  /// Returns the current length in bytes.
  pub fn len(&self) -> io::Result<u64> {
    match &self.inner {
      SpooledData::InMemory(cursor) => Ok(cursor.get_ref().len() as u64),
      SpooledData::OnDisk(file) => Ok(file.metadata()?.len()),
    }
  }

  /// Returns `true` if the current length is zero bytes.
  pub fn is_empty(&self) -> io::Result<bool> {
    Ok(self.len()? == 0)
  }

  fn maybe_roll_for_write(&mut self, add_bytes: Option<u64>) -> io::Result<()> {
    if let SpooledData::InMemory(cursor) = &self.inner {
      let exceeds = match add_bytes {
        Some(0) => false,
        Some(n) => cursor.position().checked_add(n).is_none_or(|end| end > self.max_size as u64),
        None => true,
      };
      if exceeds {
        self.roll()?;
      }
    }
    Ok(())
  }
}

impl Read for SpooledTempFile {
  fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.read(buf),
      SpooledData::OnDisk(file) => file.read(buf),
    }
  }

  fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.read_vectored(bufs),
      SpooledData::OnDisk(file) => file.read_vectored(bufs),
    }
  }

  fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.read_to_end(buf),
      SpooledData::OnDisk(file) => file.read_to_end(buf),
    }
  }

  fn read_to_string(&mut self, buf: &mut String) -> io::Result<usize> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.read_to_string(buf),
      SpooledData::OnDisk(file) => file.read_to_string(buf),
    }
  }

  fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.read_exact(buf),
      SpooledData::OnDisk(file) => file.read_exact(buf),
    }
  }
}

impl Write for SpooledTempFile {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    self.maybe_roll_for_write(Some(buf.len() as u64))?;
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.write(buf),
      SpooledData::OnDisk(file) => file.write(buf),
    }
  }

  fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    let total = bufs.iter().try_fold(0u64, |acc, s| acc.checked_add(s.len() as u64));
    self.maybe_roll_for_write(total)?;
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.write_vectored(bufs),
      SpooledData::OnDisk(file) => file.write_vectored(bufs),
    }
  }

  fn flush(&mut self) -> io::Result<()> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.flush(),
      SpooledData::OnDisk(file) => file.flush(),
    }
  }
}

impl Seek for SpooledTempFile {
  fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.seek(pos),
      SpooledData::OnDisk(file) => file.seek(pos),
    }
  }

  fn stream_position(&mut self) -> io::Result<u64> {
    match &mut self.inner {
      SpooledData::InMemory(cursor) => cursor.stream_position(),
      SpooledData::OnDisk(file) => file.stream_position(),
    }
  }
}
