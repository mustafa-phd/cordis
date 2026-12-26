#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::{Fs, OpenOptions};
use cordis_fs::{FsError, FsErrorCode};
#[cfg(any(feature = "memory", feature = "local"))]
use futures_util::{
  StreamExt,
  io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, BufWriter, copy},
};
use std::io::ErrorKind;
#[cfg(any(feature = "memory", feature = "local"))]
use std::io::SeekFrom;
#[cfg(feature = "memory")]
use std::sync::Arc;

#[cfg(any(feature = "memory", feature = "local"))]
fn assert_io_err(err: std::io::Error, kind: ErrorKind, code: FsErrorCode) {
  assert_eq!(err.kind(), kind, "unexpected io::ErrorKind: {err:?}");
  let inner = err.get_ref().and_then(|e| e.downcast_ref::<FsError>()).expect("expected inner FsError payload");
  assert_eq!(inner.code, code, "unexpected inner FsErrorCode: {inner:?}");
}

#[cfg(any(feature = "memory", feature = "local"))]
async fn assert_opened_file_async_io(fs: &Fs, base: &str) {
  let rw = format!("{base}rw.txt");
  let mut f = fs.open(rw.as_str(), OpenOptions::new().read(true).write(true).create(true).truncate(true)).await.unwrap();

  // Sequential AsyncWriteExt + AsyncSeekExt + AsyncReadExt.
  f.write_all(b"hello ").await.unwrap();
  f.write_all(b"world").await.unwrap();
  f.flush().await.unwrap();
  assert_eq!(f.stream_position().await.unwrap(), 11);

  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  let mut text = String::new();
  f.read_to_string(&mut text).await.unwrap();
  assert_eq!(text, "hello world");
  assert_eq!(f.stream_position().await.unwrap(), 11);

  // Seek Start / Current / End and overwrite middle bytes.
  assert_eq!(f.seek(SeekFrom::Start(6)).await.unwrap(), 6);
  f.write_all(b"rust!").await.unwrap();
  assert_eq!(f.seek(SeekFrom::Current(-5)).await.unwrap(), 6);
  let mut tail = [0u8; 5];
  f.read_exact(&mut tail).await.unwrap();
  assert_eq!(&tail, b"rust!");

  assert_eq!(f.seek(SeekFrom::End(-5)).await.unwrap(), 6);
  let mut end_buf = Vec::new();
  f.read_to_end(&mut end_buf).await.unwrap();
  assert_eq!(end_buf, b"rust!");
  assert_eq!(f.seek(SeekFrom::End(0)).await.unwrap(), 11);

  // Seek past EOF: reading returns 0, writing zero-fills gap.
  assert_eq!(f.seek(SeekFrom::End(3)).await.unwrap(), 14);
  let mut eof_probe = [0u8; 4];
  assert_eq!(f.read(&mut eof_probe).await.unwrap(), 0);
  f.write_all(b"Z").await.unwrap();
  assert_eq!(f.stream_position().await.unwrap(), 15);
  assert_eq!(f.read_at(11, 4).await.unwrap(), b"\0\0\0Z");

  // Negative and overflowing seeks return InvalidInput without corrupting cursor.
  assert_eq!(f.seek(SeekFrom::Start(0)).await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Current(-1)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Current(i64::MIN)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.seek(SeekFrom::End(-100)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), 0);
  assert_eq!(f.seek(SeekFrom::Start(u64::MAX)).await.unwrap(), u64::MAX);
  assert_eq!(f.seek(SeekFrom::Current(1)).await.unwrap_err().kind(), ErrorKind::InvalidInput);
  assert_eq!(f.stream_position().await.unwrap(), u64::MAX);

  // Clone preserves cursor independently while sharing the underlying handle.
  assert_eq!(f.seek(SeekFrom::Start(6)).await.unwrap(), 6);
  let mut cloned = f.clone();
  assert_eq!(cloned.stream_position().await.unwrap(), 6);
  let mut part = [0u8; 4];
  cloned.read_exact(&mut part).await.unwrap();
  assert_eq!(&part, b"rust");
  assert_eq!(cloned.stream_position().await.unwrap(), 10);
  assert_eq!(f.stream_position().await.unwrap(), 6);

  // AsyncWriteExt::close closes shared handle and is idempotent; subsequent ops fail cleanly.
  f.close().await.unwrap();
  assert!(f.is_closed());
  assert!(cloned.is_closed());
  f.close().await.unwrap();
  assert_io_err(f.read(&mut [0u8; 1]).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(f.write(b"x").await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(f.flush().await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(f.seek(SeekFrom::Start(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(f.seek(SeekFrom::Current(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);
  assert_io_err(f.seek(SeekFrom::End(0)).await.unwrap_err(), ErrorKind::InvalidInput, FsErrorCode::InvalidPath);

  // BufWriter + BufReader + AsyncBufReadExt::lines.
  let lines_url = format!("{base}lines.txt");
  {
    let w = fs.open(lines_url.as_str(), OpenOptions::new().write(true).create(true).truncate(true)).await.unwrap();
    let mut bw = BufWriter::with_capacity(8, w);
    bw.write_all(b"alpha\nbeta\ngamma\n").await.unwrap();
    bw.flush().await.unwrap();
    bw.close().await.unwrap();
  }
  {
    let r = fs.open(lines_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
    let br = BufReader::with_capacity(6, r);
    let collected: Vec<String> = br.lines().map(|l| l.unwrap()).collect().await;
    assert_eq!(collected, vec!["alpha", "beta", "gamma"]);
  }

  // futures_util::io::copy with multi-chunk payload.
  let src_url = format!("{base}copy_src.bin");
  let dst_url = format!("{base}copy_dst.bin");
  let payload: Vec<u8> = (0..24 * 1024).map(|i| (i % 251) as u8).collect();
  fs.write_file(src_url.as_str(), payload.clone()).await.unwrap();
  {
    let mut src = fs.open(src_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
    let mut dst = fs.open(dst_url.as_str(), OpenOptions::new().write(true).create(true).truncate(true)).await.unwrap();
    let copied = copy(&mut src, &mut dst).await.unwrap();
    assert_eq!(copied, payload.len() as u64);
    dst.flush().await.unwrap();
    dst.close().await.unwrap();
  }
  assert_eq!(fs.read_bytes(dst_url.as_str()).await.unwrap(), payload);

  // Read-only and write-only permission violations.
  let mut ro = fs.open(lines_url.as_str(), OpenOptions::new().read(true)).await.unwrap();
  assert_io_err(ro.write(b"nope").await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(ro.write(b"").await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  ro.close().await.unwrap();

  let mut wo = fs.open(lines_url.as_str(), OpenOptions::new().write(true)).await.unwrap();
  assert_io_err(wo.read(&mut [0u8; 4]).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  assert_io_err(wo.read(&mut []).await.unwrap_err(), ErrorKind::PermissionDenied, FsErrorCode::PermissionDenied);
  wo.close().await.unwrap();

  // Append mode: writes always append to EOF and keep cursor coherent.
  let app_url = format!("{base}append.txt");
  fs.write_file(app_url.as_str(), "hello").await.unwrap();
  {
    let mut af = fs.open(app_url.as_str(), OpenOptions::new().read(true).append(true)).await.unwrap();
    af.write_all(b" world").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 11);
    assert_eq!(af.seek(SeekFrom::Start(0)).await.unwrap(), 0);
    let mut head = [0u8; 5];
    af.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"hello");
    assert_eq!(af.stream_position().await.unwrap(), 5);
    af.write_all(b"!").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 12);
    af.write_all(b"!!").await.unwrap();
    assert_eq!(af.stream_position().await.unwrap(), 14);
    af.flush().await.unwrap();
    af.close().await.unwrap();
  }
  assert_eq!(fs.read_text(app_url.as_str()).await.unwrap(), "hello world!!!");

  // Write-only append via BufWriter.
  {
    let af = fs.open(app_url.as_str(), OpenOptions::new().append(true)).await.unwrap();
    let mut bw = BufWriter::new(af);
    bw.write_all(b"+tail").await.unwrap();
    bw.flush().await.unwrap();
    bw.close().await.unwrap();
  }
  assert_eq!(fs.read_text(app_url.as_str()).await.unwrap(), "hello world!!!+tail");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn opened_file_async_io_memory() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  fs.mkdir_all("memory:///async_io/").await.unwrap();
  assert_opened_file_async_io(&fs, "memory:///async_io/").await;
}

#[cfg(feature = "local")]
#[tokio::test]
async fn opened_file_async_io_local() {
  let dir = crate::common::TestDir::new("async-io");
  let fs = crate::common::local_fs();
  let base = dir.url("async_io/");
  fs.mkdir_all(&base).await.unwrap();
  assert_opened_file_async_io(&fs, base.as_str()).await;
}

#[test]
fn fs_error_to_io_error_mapping() {
  let cases = [
    (FsErrorCode::NotFound, ErrorKind::NotFound),
    (FsErrorCode::AlreadyExists, ErrorKind::AlreadyExists),
    (FsErrorCode::NotADirectory, ErrorKind::NotADirectory),
    (FsErrorCode::IsADirectory, ErrorKind::IsADirectory),
    (FsErrorCode::DirectoryNotEmpty, ErrorKind::DirectoryNotEmpty),
    (FsErrorCode::PermissionDenied, ErrorKind::PermissionDenied),
    (FsErrorCode::InterceptDenied, ErrorKind::PermissionDenied),
    (FsErrorCode::Busy, ErrorKind::ResourceBusy),
    (FsErrorCode::CrossesDevices, ErrorKind::CrossesDevices),
    (FsErrorCode::NotSupported, ErrorKind::Unsupported),
    (FsErrorCode::NoProvider, ErrorKind::Unsupported),
    (FsErrorCode::InvalidPath, ErrorKind::InvalidInput),
    (FsErrorCode::VersionMismatch, ErrorKind::Other),
    (FsErrorCode::Unknown, ErrorKind::Other),
  ];
  for (code, expected_kind) in cases {
    let fs_err = FsError::new(code, None, format!("test {code}"));
    let io_err: std::io::Error = fs_err.clone().into();
    assert_eq!(io_err.kind(), expected_kind, "code={code:?}");
    let inner = io_err.get_ref().and_then(|e| e.downcast_ref::<FsError>()).expect("inner FsError missing");
    assert_eq!(inner, &fs_err);
  }
}
