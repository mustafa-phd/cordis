use crate::common_temp_dir::TempDir as OsTempDir;
use cordis_fs::{SpooledData, SpooledTempFile};
use std::io::{ErrorKind, IoSlice, IoSliceMut, Read, Seek, SeekFrom, Write};

#[test]
fn in_memory_fast_path_and_into_inner() {
  let mut f = SpooledTempFile::new(32);
  assert_eq!(f.max_size(), 32);
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 0);
  assert!(f.is_empty().unwrap());
  assert!(matches!(f.inner(), SpooledData::InMemory(_)));

  f.write_all(b"hello world").unwrap();
  f.flush().unwrap();
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 11);
  assert!(!f.is_empty().unwrap());
  assert_eq!(f.stream_position().unwrap(), 11);

  f.seek(SeekFrom::Start(0)).unwrap();
  let mut s = String::new();
  f.read_to_string(&mut s).unwrap();
  assert_eq!(s, "hello world");
  assert!(!f.is_rolled());

  match f.into_inner() {
    SpooledData::InMemory(cursor) => assert_eq!(cursor.into_inner(), b"hello world"),
    SpooledData::OnDisk(_) => panic!("expected InMemory"),
  }
}

#[test]
fn threshold_boundary_and_automatic_spillover() {
  let tmp = OsTempDir::new("cordis-spooled-boundary");
  let mut f = SpooledTempFile::new_in(8, tmp.path());

  // Writing exactly max_size bytes stays in memory.
  f.write_all(b"12345678").unwrap();
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 8);

  // Zero-byte write at the threshold does not spill.
  assert_eq!(f.write(&[]).unwrap(), 0);
  assert!(!f.is_rolled());

  // Overwriting within max_size stays in memory.
  f.seek(SeekFrom::Start(2)).unwrap();
  f.write_all(b"CD").unwrap();
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 8);

  // Writing 1 byte past max_size triggers spillover.
  f.seek(SeekFrom::End(0)).unwrap();
  f.write_all(b"9").unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.len().unwrap(), 9);
  assert_eq!(f.stream_position().unwrap(), 9);

  f.seek(SeekFrom::Start(0)).unwrap();
  let mut out = Vec::new();
  f.read_to_end(&mut out).unwrap();
  assert_eq!(out, b"12CD56789");

  // max_size == 0 stays in memory until first non-empty write.
  let mut zero = SpooledTempFile::new_in(0, tmp.path());
  assert!(!zero.is_rolled());
  assert_eq!(zero.write(&[]).unwrap(), 0);
  assert!(!zero.is_rolled());
  zero.write_all(b"x").unwrap();
  assert!(zero.is_rolled());
  assert_eq!(zero.len().unwrap(), 1);
  zero.seek(SeekFrom::Start(0)).unwrap();
  let mut b = [0u8; 1];
  zero.read_exact(&mut b).unwrap();
  assert_eq!(&b, b"x");
}

#[test]
fn vectored_io_and_spillover_across_threshold() {
  let tmp = OsTempDir::new("cordis-spooled-vectored");
  let mut f = SpooledTempFile::new_in(10, tmp.path());

  // Vectored write within max_size stays in memory.
  let n = f.write_vectored(&[IoSlice::new(b"abc"), IoSlice::new(b"def")]).unwrap();
  assert_eq!(n, 6);
  assert!(!f.is_rolled());

  // Vectored read in memory.
  f.seek(SeekFrom::Start(0)).unwrap();
  let mut a = [0u8; 3];
  let mut b = [0u8; 3];
  let rn = f.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
  assert_eq!(rn, 6);
  assert_eq!(&a, b"abc");
  assert_eq!(&b, b"def");

  // Vectored write that pushes end past max_size spills over cleanly.
  let n2 = f.write_vectored(&[IoSlice::new(b"123"), IoSlice::new(b"456")]).unwrap();
  assert!(n2 > 0);
  assert!(f.is_rolled());
  if n2 < 6 {
    f.write_all(&b"123456"[n2..]).unwrap();
  }
  assert_eq!(f.len().unwrap(), 12);

  f.seek(SeekFrom::Start(0)).unwrap();
  let mut p1 = [0u8; 6];
  let mut p2 = [0u8; 6];
  let mut total = 0;
  while total < 12 {
    let mut slices = [IoSliceMut::new(&mut p1[total.min(6)..]), IoSliceMut::new(&mut p2[total.saturating_sub(6)..])];
    let got = f.read_vectored(&mut slices).unwrap();
    assert!(got > 0);
    total += got;
  }
  assert_eq!(&p1, b"abcdef");
  assert_eq!(&p2, b"123456");
}

#[test]
fn explicit_roll_preserves_data_cursor_and_is_idempotent() {
  let tmp = OsTempDir::new("cordis-spooled-roll");
  let mut f = SpooledTempFile::new_in(64, tmp.path());
  f.write_all(b"abcdef").unwrap();
  f.seek(SeekFrom::Start(2)).unwrap();

  f.roll().unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.stream_position().unwrap(), 2);
  assert_eq!(f.len().unwrap(), 6);

  // Second roll is a no-op and preserves position.
  f.roll().unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.stream_position().unwrap(), 2);

  let mut tail = [0u8; 4];
  f.read_exact(&mut tail).unwrap();
  assert_eq!(&tail, b"cdef");

  // Overwrite in the middle on disk and verify via into_inner(OnDisk).
  f.seek(SeekFrom::Start(1)).unwrap();
  f.write_all(b"XY").unwrap();
  f.flush().unwrap();

  match f.into_inner() {
    SpooledData::OnDisk(mut file) => {
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
      }
      file.seek(SeekFrom::Start(0)).unwrap();
      let mut all = Vec::new();
      file.read_to_end(&mut all).unwrap();
      assert_eq!(all, b"aXYdef");
    }
    SpooledData::InMemory(_) => panic!("expected OnDisk"),
  }
}

#[test]
fn seek_past_eof_and_write_zero_fills_across_spillover() {
  let tmp = OsTempDir::new("cordis-spooled-seek-eof");
  let mut f = SpooledTempFile::new_in(8, tmp.path());
  f.write_all(b"hi").unwrap();

  // Seek past max_size does not spill on its own.
  assert_eq!(f.seek(SeekFrom::Start(12)).unwrap(), 12);
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 2);

  // Writing at offset 12 spills over and zero-fills 2..12.
  f.write_all(b"!").unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.len().unwrap(), 13);

  f.seek(SeekFrom::Start(0)).unwrap();
  let mut out = Vec::new();
  f.read_to_end(&mut out).unwrap();
  let mut expected = Vec::from(&b"hi"[..]);
  expected.resize(12, 0);
  expected.push(b'!');
  assert_eq!(out, expected);

  // Seeking before byte 0 errors cleanly.
  assert_eq!(f.seek(SeekFrom::Current(-100)).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn set_len_in_memory_spillover_and_on_disk() {
  let tmp = OsTempDir::new("cordis-spooled-set-len");
  let mut f = SpooledTempFile::new_in(8, tmp.path());
  f.write_all(b"abcd").unwrap();
  f.seek(SeekFrom::Start(2)).unwrap();

  // Grow within max_size stays in memory and preserves cursor position.
  f.set_len(6).unwrap();
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 6);
  assert_eq!(f.stream_position().unwrap(), 2);

  // Shrink within max_size stays in memory and preserves cursor position.
  f.set_len(3).unwrap();
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 3);
  assert_eq!(f.stream_position().unwrap(), 2);

  // Grow past max_size spills over to disk and preserves cursor position.
  f.set_len(12).unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.len().unwrap(), 12);
  assert_eq!(f.stream_position().unwrap(), 2);

  // Verify contents: "abc" followed by 9 zero bytes.
  f.seek(SeekFrom::Start(0)).unwrap();
  let mut buf = Vec::new();
  f.read_to_end(&mut buf).unwrap();
  assert_eq!(buf, b"abc\0\0\0\0\0\0\0\0\0");

  // Truncate on disk back to 0.
  f.set_len(0).unwrap();
  assert!(f.is_rolled());
  assert_eq!(f.len().unwrap(), 0);
  assert!(f.is_empty().unwrap());
}

#[test]
fn anonymous_cleanup_on_drop_and_failed_roll_keeps_memory_intact() {
  let tmp = OsTempDir::new("cordis-spooled-cleanup");
  {
    let mut f = SpooledTempFile::new_in(4, tmp.path());
    f.write_all(b"0123456789").unwrap();
    assert!(f.is_rolled());
    // Anonymous temp file is invisible in the directory even while open.
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
  }
  // Directory remains completely clean after drop.
  assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);

  // Failed spillover into a missing directory preserves in-memory data and cursor position.
  let missing = tmp.path().join("does-not-exist");
  let mut f = SpooledTempFile::new_in(4, &missing);
  f.write_all(b"abcd").unwrap();
  f.seek(SeekFrom::Start(1)).unwrap();

  let err = f.roll().unwrap_err();
  assert_eq!(err.kind(), ErrorKind::NotFound);
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 4);
  assert_eq!(f.stream_position().unwrap(), 1);

  // Attempting a write that would spill also fails without corrupting state.
  f.seek(SeekFrom::End(0)).unwrap();
  assert_eq!(f.write(b"e").unwrap_err().kind(), ErrorKind::NotFound);
  assert!(!f.is_rolled());
  assert_eq!(f.len().unwrap(), 4);

  f.seek(SeekFrom::Start(0)).unwrap();
  let mut data = Vec::new();
  f.read_to_end(&mut data).unwrap();
  assert_eq!(data, b"abcd");
}
