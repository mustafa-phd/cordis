use std::collections::VecDeque;
use std::io::{self, BufRead, Read};

use bytes::{Buf, Bytes, BytesMut};

use crate::error::HttpError;

use super::ContentEncoding;

/// Fixed per-poll output chunk size (16 KiB) for bounded streaming decompression.
pub(super) const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;

/// Reusable `BytesMut` slab capacity (64 KiB) for zero-copy `split().freeze()` output chunks.
const DECOMPRESS_OUTPUT_SLAB_BYTES: usize = 64 * 1024;

/// Minimum decompressed byte count before applying `max_decompression_ratio` checks,
/// avoiding false positives on tiny legitimate payloads.
const RATIO_CHECK_MIN_OUTPUT_BYTES: usize = 1024;

/// Maximum initial bytes buffered for `deflate` RFC 1950 -> RFC 1951 fallback probing.
const DEFLATE_PROBE_BUFFER_LIMIT: usize = 64 * 1024;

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
        let mut chunks = VecDeque::new();
        if !data.is_empty() {
            chunks.push_back(data);
        }
        Self { chunks, eof }
    }

    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.chunks.push_back(chunk);
        }
    }

    fn set_eof(&mut self) {
        self.eof = true;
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

    fn consume(&mut self, amt: usize) {
        let mut remaining = amt;
        while remaining > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if remaining >= front.len() {
                remaining -= front.len();
                self.chunks.pop_front();
            } else {
                front.advance(remaining);
                remaining = 0;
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
            Self::Raw(decoder) => decoder.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::ZlibWithFallback { decoder, eof, .. } => {
                *eof = true;
                decoder.get_mut().set_eof();
            }
            Self::Raw(decoder) => decoder.get_mut().set_eof(),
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
                    Ok(_) => {
                        if *produced_any || saved_input.is_empty() {
                            return StageRead::Eof;
                        }
                        // Zlib yielded 0 bytes without producing output on non-empty input:
                        // retry with raw RFC 1951 deflate.
                        let raw_bytes = Bytes::from(std::mem::take(saved_input));
                        let was_eof = *eof;
                        *self = Self::Raw(Box::new(flate2::bufread::DeflateDecoder::new(
                            ChunkReader::from_bytes(raw_bytes, was_eof),
                        )));
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return StageRead::NeedsInput;
                    }
                    Err(e) => {
                        if !*produced_any && !saved_input.is_empty() {
                            let raw_bytes = Bytes::from(std::mem::take(saved_input));
                            let was_eof = *eof;
                            *self = Self::Raw(Box::new(flate2::bufread::DeflateDecoder::new(
                                ChunkReader::from_bytes(raw_bytes, was_eof),
                            )));
                            continue;
                        }
                        return StageRead::Error(e);
                    }
                },
                Self::Raw(decoder) => {
                    return map_read_result(read_ignoring_interrupted(decoder.as_mut(), out));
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
            Self::Deflate(stage) => stage.push_input(chunk),
            Self::Brotli(dec) => dec.get_mut().push(chunk),
        }
    }

    fn set_eof(&mut self) {
        match self {
            Self::Gzip(dec) => dec.get_mut().set_eof(),
            Self::Deflate(stage) => stage.set_eof(),
            Self::Brotli(dec) => dec.get_mut().set_eof(),
        }
    }

    fn read_output(&mut self, out: &mut [u8]) -> StageRead {
        match self {
            Self::Gzip(dec) => map_read_result(read_ignoring_interrupted(dec.as_mut(), out)),
            Self::Deflate(stage) => stage.read_output(out),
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

pub(super) enum PipelineStep {
    Output(Bytes),
    NeedsInput,
    Eof,
    Error(HttpError),
}

/// Multi-stage synchronous decompression engine writing output directly into reusable
/// `BytesMut` slabs and emitting zero-copy `Bytes` chunks via `split().freeze()`.
pub(super) struct DecompressPipeline {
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
    pub(super) fn new(
        layers: &[ContentEncoding],
        max_body_bytes: Option<usize>,
        max_decompression_ratio: Option<usize>,
    ) -> Self {
        let stages: Vec<DecoderStage> = layers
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

    #[inline]
    pub(super) fn total_in(&self) -> usize {
        self.total_in
    }

    #[inline]
    pub(super) fn total_out(&self) -> usize {
        self.total_out
    }

    pub(super) fn push_input(&mut self, chunk: Bytes) {
        if chunk.is_empty() {
            return;
        }
        self.total_in = self.total_in.saturating_add(chunk.len());
        self.stages[0].push_input(chunk);
    }

    pub(super) fn set_eof(&mut self) {
        self.stages[0].set_eof();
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
            // Intermediate stages in stacked encodings (e.g. br -> gzip) may include framing
            // overhead slightly above small final limits; cap them safely while enforcing exact
            // `limit` on the final decompressed output.
            let effective_limit = if is_final_stage {
                limit
            } else {
                limit.saturating_add(4096)
            };
            if out_bytes > effective_limit {
                return Err(HttpError::decode_error(format!(
                    "decompressed response body exceeds maximum size of {limit} bytes"
                )));
            }
        }
        if let Some(max_ratio) = self.max_decompression_ratio
            && out_bytes > RATIO_CHECK_MIN_OUTPUT_BYTES
        {
            let allowed = self.total_in.max(1).saturating_mul(max_ratio);
            if out_bytes > allowed {
                return Err(HttpError::decode_error(format!(
                    "decompressed response body exceeds maximum expansion ratio of {max_ratio}x"
                )));
            }
        }
        Ok(())
    }

    /// Advances the multi-stage pipeline until a final output chunk, EOF, error, or
    /// input starvation (`NeedsInput`) is reached.
    pub(super) fn step(&mut self) -> PipelineStep {
        let last_idx = self.stages.len() - 1;
        loop {
            // 1. Drain the final decompression stage first so output chunks are yielded
            //    incrementally with bounded memory.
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
                StageChunk::Error(err) => {
                    return PipelineStep::Error(
                        HttpError::decode_error(format!(
                            "failed to decompress response body: {err}"
                        ))
                        .with_cause(err),
                    );
                }
                StageChunk::NeedsInput => {}
            }

            // 2. Pump intermediate stages from right to left so downstream stages receive data.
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
                    StageChunk::Error(err) => {
                        return PipelineStep::Error(
                            HttpError::decode_error(format!(
                                "failed to decompress response body: {err}"
                            ))
                            .with_cause(err),
                        );
                    }
                    StageChunk::NeedsInput => {}
                }
            }
            if !progressed {
                return PipelineStep::NeedsInput;
            }
        }
    }
}
