use std::collections::VecDeque;
use std::io::{self, BufRead, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::body::{BoxByteStream, HttpResponse, parse_content_length_header};
use crate::config::HttpHeaders;
use crate::error::HttpError;

pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";
pub(crate) const MAX_ENCODING_LAYERS: usize = 4;

#[doc(hidden)]
pub const DEFAULT_OFFLOAD_THRESHOLD_BYTES: usize = 32 * 1024;

const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;
const DECOMPRESS_OUTPUT_SLAB_BYTES: usize = 64 * 1024;
const RATIO_CHECK_MIN_OUTPUT_BYTES: usize = 1024;
const DEFLATE_PROBE_BUFFER_LIMIT: usize = 64 * 1024;
const OFFLOAD_INPUT_CHANNEL_CAPACITY: usize = 4;
const OFFLOAD_OUTPUT_CHANNEL_CAPACITY: usize = 8;

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Gzip,
    Deflate,
    Brotli,
}

#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub enum ParsedEncodings {
    None,
    Layers(Vec<ContentEncoding>),
    Unsupported,
    TooManyLayers(usize),
}

#[doc(hidden)]
pub fn parse_content_encodings(headers: &HttpHeaders) -> ParsedEncodings {
    let raw_values = headers.get_all("content-encoding");
    if raw_values.is_empty() {
        return ParsedEncodings::None;
    }
    let mut layers = Vec::new();
    for header_val in raw_values {
        for raw_token in header_val.split(',') {
            let token = raw_token.trim();
            if token.is_empty() || token.eq_ignore_ascii_case("identity") {
                continue;
            }
            if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                layers.push(ContentEncoding::Gzip);
            } else if token.eq_ignore_ascii_case("deflate") {
                layers.push(ContentEncoding::Deflate);
            } else if token.eq_ignore_ascii_case("br") {
                layers.push(ContentEncoding::Brotli);
            } else {
                return ParsedEncodings::Unsupported;
            }
            if layers.len() > MAX_ENCODING_LAYERS {
                return ParsedEncodings::TooManyLayers(layers.len());
            }
        }
    }
    if layers.is_empty() {
        return ParsedEncodings::None;
    }
    layers.reverse();
    ParsedEncodings::Layers(layers)
}

#[doc(hidden)]
pub fn maybe_decompress_response(
    response: &mut HttpResponse,
    method: &str,
    auto_decompress: bool,
    caller_supplied_accept_encoding: bool,
    caller_supplied_range: bool,
    max_body_bytes: Option<usize>,
    max_decompression_ratio: Option<usize>,
) -> Result<(), HttpError> {
    if !auto_decompress
        || caller_supplied_accept_encoding
        || caller_supplied_range
        || method.eq_ignore_ascii_case("HEAD")
        || matches!(response.status, 204 | 304)
    {
        return Ok(());
    }
    let layers = match parse_content_encodings(&response.headers) {
        ParsedEncodings::None | ParsedEncodings::Unsupported => return Ok(()),
        ParsedEncodings::TooManyLayers(_) => {
            response.cancel();
            return Err(HttpError::decode_error(format!(
                "response Content-Encoding exceeds maximum of {MAX_ENCODING_LAYERS} stacked layers"
            )));
        }
        ParsedEncodings::Layers(layers) => layers,
    };
    let known_compressed_len = if response.headers.contains("transfer-encoding") {
        None
    } else {
        parse_content_length_header(&response.headers)
    };
    if response.body.is_known_empty() || known_compressed_len == Some(0) {
        return Ok(());
    }
    let upstream = response.body.into_stream();
    let decoded_stream = DecompressStream::with_offload_threshold(
        upstream,
        &layers,
        max_body_bytes,
        max_decompression_ratio,
        DEFAULT_OFFLOAD_THRESHOLD_BYTES,
        known_compressed_len,
    );
    response.headers.remove("content-encoding");
    response.headers.remove("content-length");
    response
        .body
        .replace_with_stream(Box::pin(decoded_stream), max_body_bytes);
    Ok(())
}

struct ChunkReader {
    chunks: VecDeque<Bytes>,
    eof: bool,
}

impl ChunkReader {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            eof: false,
        }
    }

    fn from_bytes(data: Bytes, eof: bool) -> Self {
        let mut r = Self {
            chunks: VecDeque::new(),
            eof,
        };
        r.push(data);
        r
    }

    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.chunks.push_back(chunk);
        }
    }
}

impl BufRead for ChunkReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.chunks.front().is_some_and(Bytes::is_empty) {
            self.chunks.pop_front();
        }
        if let Some(front) = self.chunks.front() {
            Ok(front.as_ref())
        } else if self.eof {
            Ok(&[])
        } else {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    fn consume(&mut self, mut remaining: usize) {
        while remaining > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if remaining >= front.len() {
                remaining -= front.len();
                self.chunks.pop_front();
            } else {
                front.advance(remaining);
                break;
            }
        }
    }
}

impl Read for ChunkReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let buf = self.fill_buf()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(dst.len());
        dst[..n].copy_from_slice(&buf[..n]);
        self.consume(n);
        Ok(n)
    }
}

enum StageRead {
    Data(usize),
    NeedsInput,
    Eof,
    Error(io::Error),
}

enum StageChunk {
    Data(Bytes),
    NeedsInput,
    Eof,
    Error(io::Error),
}

enum DeflateStage {
    ZlibWithFallback {
        decoder: Box<flate2::bufread::ZlibDecoder<ChunkReader>>,
        saved_input: Vec<u8>,
        eof: bool,
        produced_any: bool,
    },
    Raw(Box<flate2::bufread::DeflateDecoder<ChunkReader>>),
}

impl DeflateStage {
    fn new() -> Self {
        Self::ZlibWithFallback {
            decoder: Box::new(flate2::bufread::ZlibDecoder::new(ChunkReader::new())),
            saved_input: Vec::new(),
            eof: false,
            produced_any: false,
        }
    }

    fn push_input(&mut self, chunk: Bytes) {
        match self {
            Self::ZlibWithFallback {
                decoder,
                saved_input,
                produced_any,
                ..
            } => {
                if !*produced_any
                    && saved_input.len().saturating_add(chunk.len()) <= DEFLATE_PROBE_BUFFER_LIMIT
                {
                    saved_input.extend_from_slice(&chunk);
                }
                decoder.get_mut().push(chunk);
            }
            Self::Raw(dec) => dec.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::ZlibWithFallback { decoder, eof, .. } => {
                *eof = true;
                decoder.get_mut().eof = true;
            }
            Self::Raw(dec) => dec.get_mut().eof = true,
        }
    }

    fn read_output(&mut self, out: &mut [u8]) -> StageRead {
        loop {
            match self {
                Self::ZlibWithFallback {
                    decoder,
                    saved_input,
                    eof,
                    produced_any,
                } => match read_ignoring_interrupted(decoder.as_mut(), out) {
                    Ok(n) if n > 0 => {
                        if !*produced_any {
                            *produced_any = true;
                            saved_input.clear();
                            saved_input.shrink_to_fit();
                        }
                        return StageRead::Data(n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return StageRead::NeedsInput;
                    }
                    res => {
                        if !*produced_any && !saved_input.is_empty() {
                            let raw = Bytes::from(std::mem::take(saved_input));
                            *self = Self::Raw(Box::new(flate2::bufread::DeflateDecoder::new(
                                ChunkReader::from_bytes(raw, *eof),
                            )));
                            continue;
                        }
                        return match res {
                            Ok(_) => StageRead::Eof,
                            Err(e) => StageRead::Error(e),
                        };
                    }
                },
                Self::Raw(dec) => {
                    return map_read_result(read_ignoring_interrupted(dec.as_mut(), out));
                }
            }
        }
    }
}

enum DecoderStage {
    Gzip(Box<flate2::bufread::MultiGzDecoder<ChunkReader>>),
    Deflate(DeflateStage),
    Brotli(Box<brotli::Decompressor<ChunkReader>>),
}

impl DecoderStage {
    fn from_encoding(encoding: ContentEncoding) -> Self {
        match encoding {
            ContentEncoding::Gzip => Self::Gzip(Box::new(flate2::bufread::MultiGzDecoder::new(
                ChunkReader::new(),
            ))),
            ContentEncoding::Deflate => Self::Deflate(DeflateStage::new()),
            ContentEncoding::Brotli => Self::Brotli(Box::new(brotli::Decompressor::new(
                ChunkReader::new(),
                4096,
            ))),
        }
    }

    fn push_input(&mut self, chunk: Bytes) {
        match self {
            Self::Gzip(dec) => dec.get_mut().push(chunk),
            Self::Deflate(s) => s.push_input(chunk),
            Self::Brotli(dec) => dec.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::Gzip(dec) => dec.get_mut().eof = true,
            Self::Deflate(s) => s.set_eof(),
            Self::Brotli(dec) => dec.get_mut().eof = true,
        }
    }

    fn read_output(&mut self, out: &mut [u8]) -> StageRead {
        match self {
            Self::Gzip(dec) => map_read_result(read_ignoring_interrupted(dec.as_mut(), out)),
            Self::Deflate(s) => s.read_output(out),
            Self::Brotli(dec) => map_read_result(read_ignoring_interrupted(dec.as_mut(), out)),
        }
    }
}

fn read_ignoring_interrupted<R: Read>(reader: &mut R, out: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(out) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn map_read_result(res: io::Result<usize>) -> StageRead {
    match res {
        Ok(0) => StageRead::Eof,
        Ok(n) => StageRead::Data(n),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => StageRead::NeedsInput,
        Err(e) => StageRead::Error(e),
    }
}

enum PipelineStep {
    Output(Bytes),
    NeedsInput,
    Eof,
    Error(HttpError),
}

struct DecompressPipeline {
    stages: Vec<DecoderStage>,
    stage_eof_propagated: Vec<bool>,
    stage_out_bytes: Vec<usize>,
    out_buf: BytesMut,
    total_in: usize,
    total_out: usize,
    max_body_bytes: Option<usize>,
    max_decompression_ratio: Option<usize>,
}

impl DecompressPipeline {
    fn new(
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
    ) -> Self {
        let stages: Vec<_> = layers
            .iter()
            .copied()
            .map(DecoderStage::from_encoding)
            .collect();
        let count = stages.len();
        Self {
            stages,
            stage_eof_propagated: vec![false; count],
            stage_out_bytes: vec![0; count],
            out_buf: BytesMut::with_capacity(DECOMPRESS_OUTPUT_SLAB_BYTES),
            total_in: 0,
            total_out: 0,
            max_body_bytes: max_body_bytes.filter(|&n| n > 0),
            max_decompression_ratio: max_decompression_ratio.filter(|&n| n > 0),
        }
    }

    fn push_input(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.total_in = self.total_in.saturating_add(chunk.len());
            self.stages[0].push_input(chunk);
        }
    }

    fn read_stage_chunk(&mut self, idx: usize) -> StageChunk {
        if self.out_buf.capacity() < DECOMPRESS_CHUNK_BYTES {
            self.out_buf.reserve(DECOMPRESS_OUTPUT_SLAB_BYTES);
        }
        self.out_buf.resize(DECOMPRESS_CHUNK_BYTES, 0);
        match self.stages[idx].read_output(&mut self.out_buf[..]) {
            StageRead::Data(n) => {
                self.out_buf.truncate(n);
                StageChunk::Data(self.out_buf.split().freeze())
            }
            StageRead::NeedsInput => {
                self.out_buf.clear();
                StageChunk::NeedsInput
            }
            StageRead::Eof => {
                self.out_buf.clear();
                StageChunk::Eof
            }
            StageRead::Error(err) => {
                self.out_buf.clear();
                StageChunk::Error(err)
            }
        }
    }

    fn check_output_limits(&self, out_bytes: usize, is_final_stage: bool) -> Result<(), HttpError> {
        if let Some(limit) = self.max_body_bytes {
            let effective = if is_final_stage {
                limit
            } else {
                limit.saturating_add(4096)
            };
            if out_bytes > effective {
                return Err(HttpError::decode_error(format!(
                    "decompressed response body exceeds maximum size of {limit} bytes"
                )));
            }
        }
        if let Some(max_ratio) = self.max_decompression_ratio
            && out_bytes > RATIO_CHECK_MIN_OUTPUT_BYTES
            && out_bytes > self.total_in.max(1).saturating_mul(max_ratio)
        {
            return Err(HttpError::decode_error(format!(
                "decompressed response body exceeds maximum expansion ratio of {max_ratio}x"
            )));
        }
        Ok(())
    }

    fn step(&mut self) -> PipelineStep {
        let last_idx = self.stages.len() - 1;
        let decode_err = |err: io::Error| {
            PipelineStep::Error(
                HttpError::decode_error(format!("failed to decompress response body: {err}"))
                    .with_cause(err),
            )
        };
        loop {
            match self.read_stage_chunk(last_idx) {
                StageChunk::Data(chunk) => {
                    self.total_out = self.total_out.saturating_add(chunk.len());
                    self.stage_out_bytes[last_idx] = self.total_out;
                    if let Err(err) = self.check_output_limits(self.total_out, true) {
                        return PipelineStep::Error(err);
                    }
                    return PipelineStep::Output(chunk);
                }
                StageChunk::Eof => return PipelineStep::Eof,
                StageChunk::Error(err) => return decode_err(err),
                StageChunk::NeedsInput => {}
            }
            let mut progressed = false;
            for idx in (0..last_idx).rev() {
                if self.stage_eof_propagated[idx] {
                    continue;
                }
                match self.read_stage_chunk(idx) {
                    StageChunk::Data(chunk) => {
                        self.stage_out_bytes[idx] =
                            self.stage_out_bytes[idx].saturating_add(chunk.len());
                        if let Err(err) = self.check_output_limits(self.stage_out_bytes[idx], false)
                        {
                            return PipelineStep::Error(err);
                        }
                        self.stages[idx + 1].push_input(chunk);
                        progressed = true;
                        break;
                    }
                    StageChunk::Eof => {
                        self.stage_eof_propagated[idx] = true;
                        self.stages[idx + 1].set_eof();
                        progressed = true;
                        break;
                    }
                    StageChunk::Error(err) => return decode_err(err),
                    StageChunk::NeedsInput => {}
                }
            }
            if !progressed {
                return PipelineStep::NeedsInput;
            }
        }
    }
}

enum WorkerInput {
    Chunk(Bytes),
    UpstreamErr(HttpError),
    Eof,
}

struct OffloadedDecompressor {
    out_rx: mpsc::Receiver<Result<Bytes, HttpError>>,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    feeder_handle: Option<JoinHandle<()>>,
    _worker_handle: JoinHandle<()>,
}

impl OffloadedDecompressor {
    fn spawn(
        handle: &Handle,
        mut pipeline: DecompressPipeline,
        upstream: Option<BoxByteStream>,
        mut upstream_eof: bool,
    ) -> Self {
        let (out_tx, out_rx) = mpsc::channel(OFFLOAD_OUTPUT_CHANNEL_CAPACITY);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let (mut in_rx, feeder_handle) = if !upstream_eof && let Some(mut stream) = upstream {
            let (in_tx, in_rx) = mpsc::channel(OFFLOAD_INPUT_CHANNEL_CAPACITY);
            let (fc, fn_) = (Arc::clone(&cancel), Arc::clone(&cancel_notify));
            let feeder = handle.spawn(async move {
                while !fc.load(Ordering::Acquire) {
                    let permit = tokio::select! {
                        biased;
                        _ = fn_.notified() => break,
                        res = in_tx.reserve() => match res { Ok(p) => p, Err(_) => break },
                    };
                    let item = tokio::select! {
                        biased;
                        _ = fn_.notified() => break,
                        next = stream.next() => next,
                    };
                    match item {
                        Some(Ok(chunk)) if !chunk.is_empty() => {
                            permit.send(WorkerInput::Chunk(chunk));
                        }
                        Some(Ok(_)) => {}
                        Some(Err(err)) => {
                            permit.send(WorkerInput::UpstreamErr(err));
                            break;
                        }
                        None => {
                            permit.send(WorkerInput::Eof);
                            break;
                        }
                    }
                }
            });
            (Some(in_rx), Some(feeder))
        } else {
            (None, None)
        };

        let (wc, wn) = (Arc::clone(&cancel), Arc::clone(&cancel_notify));
        let worker_handle = handle.spawn_blocking(move || {
            let signal_cancel = || {
                wc.store(true, Ordering::Release);
                wn.notify_waiters();
            };
            while !wc.load(Ordering::Acquire) {
                match pipeline.step() {
                    PipelineStep::Output(chunk) => {
                        if out_tx.blocking_send(Ok(chunk)).is_err() {
                            signal_cancel();
                            break;
                        }
                    }
                    PipelineStep::Eof => {
                        signal_cancel();
                        break;
                    }
                    PipelineStep::Error(err) => {
                        let _ = out_tx.blocking_send(Err(err));
                        signal_cancel();
                        break;
                    }
                    PipelineStep::NeedsInput => {
                        let Some(rx) = (!upstream_eof).then_some(in_rx.as_mut()).flatten() else {
                            break;
                        };
                        match rx.blocking_recv() {
                            Some(WorkerInput::Chunk(chunk)) => pipeline.push_input(chunk),
                            Some(WorkerInput::UpstreamErr(err)) => {
                                let _ = out_tx.blocking_send(Err(err));
                                signal_cancel();
                                break;
                            }
                            Some(WorkerInput::Eof) => {
                                upstream_eof = true;
                                if pipeline.total_in == 0 {
                                    break;
                                }
                                pipeline.stages[0].set_eof();
                            }
                            None => break,
                        }
                    }
                }
            }
        });
        Self {
            out_rx,
            cancel,
            cancel_notify,
            feeder_handle,
            _worker_handle: worker_handle,
        }
    }
}

impl Drop for OffloadedDecompressor {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
        self.out_rx.close();
        if let Some(feeder) = self.feeder_handle.take() {
            feeder.abort();
        }
    }
}

enum DecompressState {
    Inline {
        upstream: Option<BoxByteStream>,
        pipeline: DecompressPipeline,
        upstream_eof: bool,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    },
    Offloaded(OffloadedDecompressor),
    Finished,
}

#[doc(hidden)]
pub struct DecompressStream {
    state: DecompressState,
}

impl DecompressStream {
    #[doc(hidden)]
    pub fn new(
        upstream: BoxByteStream,
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
    ) -> Self {
        Self::with_offload_threshold(
            upstream,
            layers,
            max_body_bytes,
            max_decompression_ratio,
            DEFAULT_OFFLOAD_THRESHOLD_BYTES,
            None,
        )
    }

    #[doc(hidden)]
    pub fn with_offload_threshold(
        upstream: BoxByteStream,
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    ) -> Self {
        Self {
            state: DecompressState::Inline {
                upstream: Some(upstream),
                pipeline: DecompressPipeline::new(layers, max_body_bytes, max_decompression_ratio),
                upstream_eof: false,
                offload_threshold,
                known_compressed_len,
            },
        }
    }

    #[doc(hidden)]
    pub fn is_offloaded(&self) -> bool {
        matches!(self.state, DecompressState::Offloaded(_))
    }

    fn should_promote(
        pipeline: &DecompressPipeline,
        offload_threshold: usize,
        known_compressed_len: Option<u64>,
    ) -> bool {
        offload_threshold != usize::MAX
            && (offload_threshold == 0
                || known_compressed_len.is_some_and(|len| len >= offload_threshold as u64)
                || pipeline.total_in >= offload_threshold
                || pipeline.total_out >= offload_threshold)
    }

    fn try_promote_to_offloaded(&mut self) -> bool {
        let Ok(handle) = Handle::try_current() else {
            return false;
        };
        let prev = std::mem::replace(&mut self.state, DecompressState::Finished);
        let DecompressState::Inline {
            upstream,
            pipeline,
            upstream_eof,
            ..
        } = prev
        else {
            self.state = prev;
            return false;
        };
        self.state = DecompressState::Offloaded(OffloadedDecompressor::spawn(
            &handle,
            pipeline,
            upstream,
            upstream_eof,
        ));
        true
    }
}

impl Stream for DecompressStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.state {
                DecompressState::Finished => return Poll::Ready(None),
                DecompressState::Offloaded(offloaded) => match offloaded.out_rx.poll_recv(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(chunk))) => return Poll::Ready(Some(Ok(chunk))),
                    Poll::Ready(other) => {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(other);
                    }
                },
                DecompressState::Inline {
                    pipeline,
                    offload_threshold,
                    known_compressed_len,
                    ..
                } => {
                    if Self::should_promote(pipeline, *offload_threshold, *known_compressed_len)
                        && this.try_promote_to_offloaded()
                    {
                        continue;
                    }
                    let DecompressState::Inline {
                        upstream,
                        pipeline,
                        upstream_eof,
                        offload_threshold,
                        ..
                    } = &mut this.state
                    else {
                        continue;
                    };
                    match pipeline.step() {
                        PipelineStep::Output(chunk) => return Poll::Ready(Some(Ok(chunk))),
                        PipelineStep::Eof => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(None);
                        }
                        PipelineStep::Error(err) => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(Some(Err(err)));
                        }
                        PipelineStep::NeedsInput => {}
                    }
                    let Some(stream_in) = (!*upstream_eof).then_some(upstream.as_mut()).flatten()
                    else {
                        this.state = DecompressState::Finished;
                        return Poll::Ready(None);
                    };
                    match stream_in.as_mut().poll_next(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
                        Poll::Ready(Some(Ok(chunk))) => {
                            pipeline.push_input(chunk);
                            if *offload_threshold != usize::MAX
                                && pipeline.total_in >= *offload_threshold
                            {
                                let _ = this.try_promote_to_offloaded();
                            }
                        }
                        Poll::Ready(Some(Err(err))) => {
                            this.state = DecompressState::Finished;
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Ready(None) => {
                            *upstream = None;
                            *upstream_eof = true;
                            if pipeline.total_in == 0 {
                                this.state = DecompressState::Finished;
                                return Poll::Ready(None);
                            }
                            pipeline.stages[0].set_eof();
                        }
                    }
                }
            }
        }
    }
}
