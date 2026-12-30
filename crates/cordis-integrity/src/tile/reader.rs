//! Transport-agnostic C2SP `tlog-tiles` canonical path parser and read handler.

use super::*;

pub const TILE_OCTET_STREAM_CONTENT_TYPE: &str = "application/octet-stream";
pub const TILE_CHECKPOINT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
pub const TILE_IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
pub const TILE_NO_CACHE_CONTROL: &str = "no-cache";

/// Parsed canonical C2SP `tlog-tiles` read request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TileRequest {
  Checkpoint,
  HashTile { level: u8, index: u64, width: usize },
  DataTile { index: u64, width: usize },
}
impl TileRequest {
  pub const fn is_partial(&self) -> bool {
    matches!(self, Self::HashTile { width, .. } | Self::DataTile { width, .. } if *width < TILE_WIDTH)
  }
  pub const fn is_full_tile(&self) -> bool {
    matches!(self, Self::HashTile { width, .. } | Self::DataTile { width, .. } if *width == TILE_WIDTH)
  }
  pub fn parse(path: &str) -> Result<Self, IntegrityError> {
    parse_tile_path("", path)
  }
  pub fn parse_with_prefix(prefix: &str, path: &str) -> Result<Self, IntegrityError> {
    parse_tile_path(prefix, path)
  }
}

#[inline]
fn parse_3_digits(b: &[u8]) -> Option<u64> {
  let [d0, d1, d2] = *b else { return None };
  let (a, b, c) = (d0.wrapping_sub(b'0'), d1.wrapping_sub(b'0'), d2.wrapping_sub(b'0'));
  (a <= 9 && b <= 9 && c <= 9).then(|| u64::from(a) * 100 + u64::from(b) * 10 + u64::from(c))
}

#[inline]
fn parse_partial_width(bytes: &[u8]) -> Result<usize, IntegrityError> {
  let err = || ser_err("invalid C2SP partial tile width (expected canonical integer in 1..=255)");
  let (&first, rest) = bytes.split_first().ok_or_else(err)?;
  if !(b'1'..=b'9').contains(&first) || bytes.len() > 3 {
    return Err(err());
  }
  let mut width = usize::from(first - b'0');
  for &b in rest {
    let d = b.wrapping_sub(b'0');
    if d > 9 {
      return Err(err());
    }
    width = width * 10 + usize::from(d);
  }
  (width < TILE_WIDTH).then_some(width).ok_or_else(err)
}

fn parse_tile_index_and_width(bytes: &[u8], allow_partial: bool) -> Result<(u64, usize), IntegrityError> {
  let err = || ser_err("invalid C2SP tlog-tiles index");
  let (mut index, mut has_x, mut cur) = (0u64, false, bytes);
  while cur.first() == Some(&b'x') {
    if cur.len() < 5 || cur[4] != b'/' {
      return Err(err());
    }
    let chunk = parse_3_digits(&cur[1..4]).ok_or_else(err)?;
    if !has_x && chunk == 0 {
      return Err(ser_err("non-canonical C2SP tile index: leading x000 chunk"));
    }
    has_x = true;
    index = index.checked_mul(1000).and_then(|v| v.checked_add(chunk)).ok_or_else(|| ser_err("C2SP tile index overflows u64"))?;
    cur = &cur[5..];
  }
  if cur.len() < 3 {
    return Err(err());
  }
  let last = parse_3_digits(&cur[..3]).ok_or_else(err)?;
  index = index.checked_mul(1000).and_then(|v| v.checked_add(last)).ok_or_else(|| ser_err("C2SP tile index overflows u64"))?;
  cur = &cur[3..];
  let width = if cur.is_empty() {
    TILE_WIDTH
  } else if allow_partial && let Some(w_bytes) = cur.strip_prefix(b".p/") {
    parse_partial_width(w_bytes)?
  } else {
    return Err(ser_err("invalid trailing segment in C2SP tile path"));
  };
  Ok((index, width))
}

/// Parses a canonical C2SP `tlog-tiles` base-1000 `xNNN` tile index without regex.
pub fn parse_tile_index(s: &str) -> Result<u64, IntegrityError> {
  parse_tile_index_and_width(s.as_bytes(), false).map(|(index, _)| index)
}

fn parse_tile_path_trimmed(trimmed_prefix: &str, path: &str) -> Result<TileRequest, IntegrityError> {
  let rel = path.strip_prefix('/').unwrap_or(path);
  let rest = if trimmed_prefix.is_empty() {
    rel
  } else {
    rel.strip_prefix(trimmed_prefix).and_then(|s| s.strip_prefix('/')).ok_or_else(|| ser_err(format!("tile request path missing configured prefix: {path:?}")))?
  };
  if rest == "checkpoint" {
    return Ok(TileRequest::Checkpoint);
  }
  let after_tile = rest.strip_prefix("tile/").ok_or_else(|| ser_err(format!("invalid C2SP tlog-tiles path: {path:?}")))?;
  if let Some(after_data) = after_tile.strip_prefix("data/") {
    let (index, width) = parse_tile_index_and_width(after_data.as_bytes(), true)?;
    return Ok(TileRequest::DataTile { index, width });
  }
  let bytes = after_tile.as_bytes();
  if bytes.len() < 2 || bytes[1] != b'/' {
    return Err(ser_err(format!("invalid C2SP tile level in path: {path:?}")));
  }
  let level = bytes[0].wrapping_sub(b'0');
  if level > MAX_TILE_LEVEL {
    return Err(ser_err(format!("C2SP tile level out of range 0..={MAX_TILE_LEVEL}: {path:?}")));
  }
  let (index, width) = parse_tile_index_and_width(&bytes[2..], true)?;
  Ok(TileRequest::HashTile { level, index, width })
}

/// Parses a canonical C2SP `tlog-tiles` read path (`/checkpoint`, `/tile/<L>/<N>[.p/<W>]`, or `/tile/data/<N>[.p/<W>]`)
/// with an optional URL prefix validated under the same safety rules as [`format_tile_path`].
pub fn parse_tile_path(prefix: &str, path: &str) -> Result<TileRequest, IntegrityError> {
  parse_tile_path_trimmed(validate_tile_prefix(prefix)?, path)
}

/// Pluggable provider for the current C2SP signed checkpoint text served at `/checkpoint`.
pub trait CheckpointProvider: Send + Sync {
  fn read_checkpoint(&self) -> Result<Option<String>, IntegrityError>;
}
impl<F> CheckpointProvider for F
where
  F: Fn() -> Result<Option<String>, IntegrityError> + Send + Sync,
{
  fn read_checkpoint(&self) -> Result<Option<String>, IntegrityError> {
    self()
  }
}

/// Transport-agnostic C2SP `tlog-tiles` HTTP read response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TileReadResponse {
  Checkpoint { body: String },
  HashTile { level: u8, index: u64, width: usize, body: Vec<u8> },
  DataTile { index: u64, width: usize, body: Vec<u8> },
  BadRequest { message: String },
  NotFound { message: String },
}
impl TileReadResponse {
  pub const fn status_code(&self) -> u16 {
    match self {
      Self::Checkpoint { .. } | Self::HashTile { .. } | Self::DataTile { .. } => 200,
      Self::BadRequest { .. } => 400,
      Self::NotFound { .. } => 404,
    }
  }
  pub const fn content_type(&self) -> &'static str {
    match self {
      Self::HashTile { .. } | Self::DataTile { .. } => TILE_OCTET_STREAM_CONTENT_TYPE,
      Self::Checkpoint { .. } | Self::BadRequest { .. } | Self::NotFound { .. } => TILE_CHECKPOINT_CONTENT_TYPE,
    }
  }
  pub const fn cache_control(&self) -> &'static str {
    match self {
      Self::HashTile { width, .. } | Self::DataTile { width, .. } if *width == TILE_WIDTH => TILE_IMMUTABLE_CACHE_CONTROL,
      _ => TILE_NO_CACHE_CONTROL,
    }
  }
  pub fn body_bytes(&self) -> Vec<u8> {
    match self {
      Self::Checkpoint { body } => body.as_bytes().to_vec(),
      Self::HashTile { body, .. } | Self::DataTile { body, .. } => body.clone(),
      Self::BadRequest { message } | Self::NotFound { message } => format!("{message}\n").into_bytes(),
    }
  }
  pub fn into_body_bytes(self) -> Vec<u8> {
    match self {
      Self::Checkpoint { body } => body.into_bytes(),
      Self::HashTile { body, .. } | Self::DataTile { body, .. } => body,
      Self::BadRequest { message } | Self::NotFound { message } => format!("{message}\n").into_bytes(),
    }
  }
}

fn encode_hash_tile(hashes: &[Blake3Hash]) -> Vec<u8> {
  let mut out = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
  for h in hashes {
    out.extend_from_slice(h.as_bytes());
  }
  out
}

/// Transport-agnostic C2SP `tlog-tiles` read handler over a [`MerkleTileStore`] and [`CheckpointProvider`].
#[derive(Debug, Clone)]
pub struct TlogTileReader<S, C> {
  store: S,
  checkpoint: C,
  prefix: String,
}
impl<S: MerkleTileStore, C: CheckpointProvider> TlogTileReader<S, C> {
  pub fn new(store: S, checkpoint: C) -> Self {
    Self { store, checkpoint, prefix: String::new() }
  }
  pub fn with_prefix(store: S, checkpoint: C, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
    let prefix = prefix.into();
    let trimmed = validate_tile_prefix(&prefix)?.to_owned();
    Ok(Self { store, checkpoint, prefix: trimmed })
  }
  pub fn prefix(&self) -> &str {
    &self.prefix
  }
  pub fn store(&self) -> &S {
    &self.store
  }
  pub fn checkpoint_provider(&self) -> &C {
    &self.checkpoint
  }
  pub fn parse_path(&self, path: &str) -> Result<TileRequest, IntegrityError> {
    parse_tile_path_trimmed(&self.prefix, path)
  }
  pub fn handle_request(&self, path: &str) -> Result<TileReadResponse, IntegrityError> {
    let req = match self.parse_path(path) {
      Ok(req) => req,
      Err(err) => return Ok(TileReadResponse::BadRequest { message: err.to_string() }),
    };
    self.serve(req)
  }
  pub fn serve(&self, request: TileRequest) -> Result<TileReadResponse, IntegrityError> {
    match request {
      TileRequest::Checkpoint => {
        let Some(body) = self.checkpoint.read_checkpoint()? else {
          return Ok(TileReadResponse::NotFound { message: "checkpoint not found".into() });
        };
        Ok(TileReadResponse::Checkpoint { body })
      }
      TileRequest::HashTile { level, index, width } => {
        if let Err(err) = validate_tile_coords(level, width) {
          return Ok(TileReadResponse::BadRequest { message: err.to_string() });
        }
        let Some(hashes) = self.store.read_tile(level, index, width)? else {
          return Ok(TileReadResponse::NotFound { message: format!("hash tile not found: level={level} index={index} width={width}") });
        };
        (hashes.len() == width).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile width", expected: width, actual: hashes.len() })?;
        Ok(TileReadResponse::HashTile { level, index, width, body: encode_hash_tile(&hashes) })
      }
      TileRequest::DataTile { index, width } => {
        if let Err(err) = validate_tile_width(width) {
          return Ok(TileReadResponse::BadRequest { message: err.to_string() });
        }
        let Some(entries) = self.store.read_data_tile(index, width)? else {
          return Ok(TileReadResponse::NotFound { message: format!("data tile not found: index={index} width={width}") });
        };
        (entries.len() == width).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "data tile entries", expected: width, actual: entries.len() })?;
        Ok(TileReadResponse::DataTile { index, width, body: encode_data_tile(&entries)? })
      }
    }
  }
}
