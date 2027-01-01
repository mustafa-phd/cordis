use cordis_fs::{
  BoxFuture, Capabilities, ConditionalCapabilities, EntryType, Fs, FsError, FsErrorCode, FsProvider, FsResult, OpContext, RangeCapability, ReadOptions, ReadResult, Stats, SupportedOps, bytes_stream,
};
#[cfg(feature = "memory")]
use cordis_fs::{MemoryFs, OpenOptions};
use futures_util::stream;
use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
};
use url::Url;

struct MockSliceProvider {
  files: HashMap<String, (Vec<Vec<u8>>, String)>,
  caps: Capabilities,
  ops: SupportedOps,
  stat_calls: AtomicUsize,
  read_opts: Mutex<Vec<ReadOptions>>,
  stream_error_for: Option<String>,
}

impl MockSliceProvider {
  fn new(caps: Capabilities, ops: SupportedOps) -> Self {
    Self { files: HashMap::new(), caps, ops, stat_calls: AtomicUsize::new(0), read_opts: Mutex::new(Vec::new()), stream_error_for: None }
  }
  fn with_chunks(mut self, path: &str, chunks: Vec<&[u8]>, version: &str) -> Self {
    self.files.insert(path.to_string(), (chunks.into_iter().map(|c| c.to_vec()).collect(), version.to_string()));
    self
  }
  fn with_stream_error(mut self, path: &str) -> Self {
    self.stream_error_for = Some(path.to_string());
    self
  }
}

impl FsProvider for MockSliceProvider {
  fn capabilities(&self) -> Capabilities {
    self.caps
  }
  fn supported_ops(&self) -> SupportedOps {
    self.ops
  }
  fn stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    Box::pin(async move {
      self.stat_calls.fetch_add(1, Ordering::SeqCst);
      let Some((chunks, ver)) = self.files.get(url.path()) else {
        return Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"));
      };
      let size: u64 = chunks.iter().map(|c| c.len() as u64).sum();
      let version = self.caps.conditional.stat.then(|| ver.clone());
      Ok(Stats { entry_type: EntryType::File, size, mtime_ms: 0, atime_ms: None, birthtime_ms: None, mode: None, version, dev: None, ino: None })
    })
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    Box::pin(async move {
      self.read_opts.lock().unwrap().push(opts.clone());
      if self.stream_error_for.as_deref() == Some(url.path()) {
        let err = FsError::new(FsErrorCode::Busy, Some(url), "stream failed");
        let s = Box::pin(stream::once(async move { Err(err) }));
        return Ok(ReadResult { stream: s, version: None });
      }
      let Some((chunks, ver)) = self.files.get(url.path()) else {
        return Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"));
      };
      if let Some(ref exp) = opts.if_match
        && exp != ver
      {
        return Err(FsError::new(FsErrorCode::VersionMismatch, Some(url), "mismatch"));
      }
      if opts.start.is_some() || opts.end.is_some() {
        assert!(self.caps.range.is_some(), "provider without range capability received range opts: {opts:?}");
        if self.caps.range == Some(RangeCapability::Unsigned) {
          assert!(opts.start.unwrap_or(0) >= 0 && opts.end.unwrap_or(0) >= 0, "unsigned range provider received negative bounds: {opts:?}");
        }
        let all: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        let len = all.len() as u64;
        let clamp = |v: i64| if v < 0 { len.saturating_sub(v.unsigned_abs()) } else { (v as u64).min(len) };
        let a = opts.start.map_or(0, clamp) as usize;
        let b = opts.end.map_or(len, clamp).max(a as u64) as usize;
        return Ok(ReadResult { stream: bytes_stream(all[a..b].to_vec()), version: Some(ver.clone()) });
      }
      let st = stream::iter(chunks.clone().into_iter().map(Ok));
      Ok(ReadResult { stream: Box::pin(st), version: Some(ver.clone()) })
    })
  }
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_chained_slices_and_edge_cases() {
  let fs = Fs::new();
  let _m = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  let url = Url::parse("memory:///alphabet.txt").unwrap();
  fs.write_file(&url, b"0123456789abcdef".to_vec()).await.unwrap();
  let file = fs.file(&url).unwrap();

  // Positive chained slices.
  assert_eq!(file.slice(Some(2), Some(12)).slice(Some(3), Some(7)).text().await.unwrap(), "5678");
  assert_eq!(file.slice(Some(2), None).slice(Some(3), Some(5)).text().await.unwrap(), "56");
  // Negative chained slices.
  assert_eq!(file.slice(Some(-10), None).slice(Some(-4), None).text().await.unwrap(), "cdef");
  assert_eq!(file.slice(Some(-10), Some(-2)).slice(Some(1), Some(-1)).text().await.unwrap(), "789abc");
  // Mixed positive + negative + positive.
  assert_eq!(file.slice(Some(2), Some(-2)).slice(Some(-6), Some(-1)).slice(Some(1), Some(4)).text().await.unwrap(), "9ab");
  assert_eq!(file.slice(Some(-8), Some(12)).slice(Some(1), Some(3)).text().await.unwrap(), "9a");
  // Empty and out-of-bounds slices.
  assert_eq!(file.slice(Some(5), Some(5)).text().await.unwrap(), "");
  assert_eq!(file.slice(Some(10), Some(4)).slice(Some(0), Some(2)).text().await.unwrap(), "");
  assert_eq!(file.slice(Some(0), Some(4)).slice(Some(5), Some(8)).text().await.unwrap(), "");
  assert_eq!(file.slice(Some(100), None).text().await.unwrap(), "");
  assert_eq!(file.slice(Some(i64::MIN), Some(3)).text().await.unwrap(), "012");
  assert_eq!(file.slice(Some(0), Some(i64::MAX)).slice(Some(-3), None).text().await.unwrap(), "def");

  // slice(None, None) reads full file but still marks handle as sliced so write/open reject.
  let noop = file.slice(None, None);
  assert_eq!(noop.text().await.unwrap(), "0123456789abcdef");
  assert_eq!(noop.write("nope").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(noop.open(OpenOptions::new().read(true)).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Missing file must still error even on an empty slice.
  let missing = fs.file("memory:///missing.txt").unwrap().slice(Some(0), Some(0));
  assert_eq!(missing.bytes().await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn unsigned_range_provider_without_stat_falls_back_to_stream_slicing() {
  let provider =
    Arc::new(MockSliceProvider::new(Capabilities { range: Some(RangeCapability::Unsigned), ..Default::default() }, SupportedOps { read: true, stat: false, ..Default::default() }).with_chunks(
      "/data.txt",
      vec![b"012", b"345", b"6789", b"abcdef"],
      "v1",
    ));
  let fs = Fs::new();
  let _m = fs.mount("mock:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();
  let file = fs.file("mock:///data.txt").unwrap();

  // Positive first slice + negative second slice: provider gets positive first slice, stream handles second.
  let text = file.slice(Some(2), Some(14)).slice(Some(-5), Some(-1)).text().await.unwrap();
  assert_eq!(text, "9abc");
  let last_opts = provider.read_opts.lock().unwrap().last().cloned().unwrap();
  assert_eq!((last_opts.start, last_opts.end), (Some(2), Some(14)));

  // Negative first slice on unsigned provider without stat: provider gets full read, stream slices.
  let text = file.slice(Some(-6), Some(-2)).text().await.unwrap();
  assert_eq!(text, "abcd");
  let last_opts = provider.read_opts.lock().unwrap().last().cloned().unwrap();
  assert_eq!((last_opts.start, last_opts.end), (None, None));
  assert_eq!(provider.stat_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn no_range_provider_stream_slicing_multi_chunk_errors_and_early_stop() {
  let polled = Arc::new(AtomicUsize::new(0));
  struct CountingProvider {
    polled: Arc<AtomicUsize>,
  }
  impl FsProvider for CountingProvider {
    fn capabilities(&self) -> Capabilities {
      Capabilities { range: None, conditional: ConditionalCapabilities { read: true, stat: false, ..Default::default() }, ..Default::default() }
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { read: true, stat: true, ..Default::default() }
    }
    fn stat(&self, _url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      panic!("unversioned stat must not be called when if_match is set or range is None");
    }
    fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      let polled = Arc::clone(&self.polled);
      Box::pin(async move {
        assert_eq!((opts.start, opts.end), (None, None));
        if let Some(ref exp) = opts.if_match
          && exp != "v1"
        {
          return Err(FsError::new(FsErrorCode::VersionMismatch, Some(url), "mismatch"));
        }
        let chunks: Vec<Vec<u8>> = vec![b"012".to_vec(), b"345".to_vec(), b"678".to_vec(), b"9ab".to_vec(), b"cde".to_vec(), b"f".to_vec()];
        let st = stream::unfold((0usize, chunks, polled), |(i, chunks, polled)| async move {
          if i >= chunks.len() {
            return None;
          }
          polled.fetch_add(1, Ordering::SeqCst);
          let c = chunks[i].clone();
          Some((Ok(c), (i + 1, chunks, polled)))
        });
        Ok(ReadResult { stream: Box::pin(st), version: Some("v1".into()) })
      })
    }
  }

  let fs = Fs::new();
  let _m = fs.mount("norng:", Arc::new(CountingProvider { polled: Arc::clone(&polled) })).unwrap();
  let file = fs.file("norng:///f.txt").unwrap();

  // Early termination: reading [1..4) from 6 chunks of 3 bytes must stop after 2 chunks (6 bytes >= 4).
  polled.store(0, Ordering::SeqCst);
  assert_eq!(file.slice(Some(1), Some(4)).text().await.unwrap(), "123");
  assert_eq!(polled.load(Ordering::SeqCst), 2, "stream slicer should stop polling once past slice limit");

  // Negative start + positive end stops at end - start (e.g. start=-4, end=5 -> limit=9 -> 3 chunks of 3).
  polled.store(0, Ordering::SeqCst);
  assert_eq!(file.slice(Some(-4), Some(5)).text().await.unwrap(), "");
  assert_eq!(polled.load(Ordering::SeqCst), 3, "negative-start positive-end slice should terminate at end - start");

  // Chained negative + positive + negative over multi-chunk stream.
  assert_eq!(file.slice(Some(1), Some(-1)).slice(Some(-6), Some(-1)).text().await.unwrap(), "9abcd");

  // Conditional read with if_match works without calling unversioned stat.
  let mut s = file.slice(Some(-4), None).stream_with(Some("v1".into())).unwrap();
  let mut out = Vec::new();
  while let Some(chunk) = futures_util::StreamExt::next(&mut s).await.transpose().unwrap() {
    out.extend_from_slice(&chunk);
  }
  assert_eq!(out, b"cdef");

  // Version mismatch propagates.
  let mut bad = file.slice(Some(0), Some(0)).stream_with(Some("wrong".into())).unwrap();
  assert_eq!(futures_util::StreamExt::next(&mut bad).await.unwrap().unwrap_err().code, FsErrorCode::VersionMismatch);

  // Error propagation on empty slice when source stream errors.
  let err_provider = Arc::new(MockSliceProvider::new(Capabilities { range: None, ..Default::default() }, SupportedOps { read: true, ..Default::default() }).with_stream_error("/boom.txt"));
  let _m2 = fs.mount("errp:", err_provider).unwrap();
  let err = fs.file("errp:///boom.txt").unwrap().slice(Some(0), Some(0)).bytes().await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Busy);
}

#[tokio::test]
async fn conditional_read_skips_unversioned_stat_for_chained_slices() {
  let provider = Arc::new(
    MockSliceProvider::new(
      Capabilities { range: Some(RangeCapability::Signed), conditional: ConditionalCapabilities { read: true, stat: false, ..Default::default() }, ..Default::default() },
      SupportedOps { read: true, stat: true, ..Default::default() },
    )
    .with_chunks("/v.txt", vec![b"abcdefghij"], "v7"),
  );
  let fs = Fs::new();
  let _m = fs.mount("cond:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();
  let file = fs.file("cond:///v.txt").unwrap().slice(Some(-6), None).slice(Some(1), Some(4));

  let mut st = file.stream_with(Some("v7".into())).unwrap();
  let mut out = Vec::new();
  while let Some(chunk) = futures_util::StreamExt::next(&mut st).await.transpose().unwrap() {
    out.extend_from_slice(&chunk);
  }
  assert_eq!(out, b"fgh");
  assert_eq!(provider.stat_calls.load(Ordering::SeqCst), 0, "unversioned stat must be skipped when if_match is set");
}
