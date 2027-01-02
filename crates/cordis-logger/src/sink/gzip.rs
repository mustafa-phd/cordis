use std::io::{self, Read, Write};

use flate2::Compression;
use flate2::write::GzEncoder;

struct CountingWriter<'a, W: Write> {
  inner: &'a mut W,
  written: u64,
}

impl<W: Write> Write for CountingWriter<'_, W> {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    let n = self.inner.write(buf)?;
    self.written = self.written.saturating_add(n as u64);
    Ok(n)
  }

  fn flush(&mut self) -> io::Result<()> {
    self.inner.flush()
  }
}

/// Streams `src` into `dst` as a valid RFC 1952 gzip member using bounded O(1) memory,
/// returning the total compressed byte count written to `dst`.
pub(super) fn compress_to_gzip<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<u64> {
  let mut encoder = GzEncoder::new(CountingWriter { inner: dst, written: 0 }, Compression::fast());
  io::copy(src, &mut encoder)?;
  let counter = encoder.finish()?;
  Ok(counter.written)
}
