use super::{ByteStream, FsResult, clamp_range};
use futures_util::Stream;
use std::{
  collections::VecDeque,
  pin::Pin,
  task::{Context, Poll},
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct SliceRange {
  pub(super) start: Option<i64>,
  pub(super) end: Option<i64>,
}

fn max_length(slice: SliceRange) -> Option<u64> {
  let start = slice.start.unwrap_or(0);
  match slice.end {
    None => (start < 0).then(|| start.unsigned_abs()),
    Some(end) if start >= 0 => (end >= 0).then(|| (end as u64).saturating_sub(start as u64)),
    Some(end) => {
      let neg_start = start.unsigned_abs();
      Some(if end < 0 { neg_start.saturating_sub(end.unsigned_abs()) } else { neg_start.min(end as u64) })
    }
  }
}

fn range(start: i64, end: Option<i64>) -> SliceRange {
  SliceRange { start: (start != 0).then_some(start), end }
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
      return Some(range(new_start, new_end));
    }
    if to.unwrap_or(0) <= 0 && end.unwrap_or(0) <= 0 {
      let suffix = to.unwrap_or(0).saturating_add(end.unwrap_or(0));
      return Some(range(from.saturating_add(start), Some(suffix)));
    }
  }
  if from < 0 && start < 0 && to.is_none() && end.is_none() {
    return Some(range(from.max(start), None));
  }
  None
}

pub(super) fn append_slice(slices: &[SliceRange], start: Option<i64>, end: Option<i64>) -> Vec<SliceRange> {
  let start = start.unwrap_or(0);
  if start == 0 && end.is_none() {
    return slices.to_vec();
  }
  let next = range(start, end);
  let last = slices.last().copied();
  let available = last.and_then(max_length);
  if max_length(next) == Some(0) || available == Some(0) || (start >= 0 && available.is_some_and(|avail| (start as u64) >= avail)) {
    return vec![SliceRange { start: None, end: Some(0) }];
  }
  if let Some(last) = last
    && let Some(merged) = merge(last, start, end)
  {
    let mut out = slices[..slices.len() - 1].to_vec();
    out.push(merged);
    return out;
  }
  let mut out = Vec::with_capacity(slices.len() + 1);
  out.extend_from_slice(slices);
  out.push(next);
  out
}

pub(super) fn resolve_slices(slices: &[SliceRange], size: u64) -> SliceRange {
  let mut start = 0u64;
  let mut length = size;
  for &slice in slices {
    let (from, to) = clamp_range(slice.start, slice.end, length);
    start = start.saturating_add(from);
    length = to.saturating_sub(from);
  }
  let end = start.saturating_add(length).min(i64::MAX as u64) as i64;
  let start = start.min(i64::MAX as u64) as i64;
  range(start, Some(end))
}

#[derive(Default)]
struct ByteQueue {
  chunks: VecDeque<Vec<u8>>,
  len: usize,
}

impl ByteQueue {
  fn retain_last(&mut self, bytes: Vec<u8>, capacity: usize, mut output: Option<&mut VecDeque<Vec<u8>>>) {
    let excess = self.len.saturating_add(bytes.len()).saturating_sub(capacity);
    let prefix = excess.saturating_sub(self.len);
    self.drain(excess, output.as_deref_mut());
    if prefix > 0 {
      if prefix >= bytes.len() {
        if let Some(out) = output
          && !bytes.is_empty()
        {
          out.push_back(bytes);
        }
        return;
      }
      if let Some(out) = output {
        out.push_back(bytes[..prefix].to_vec());
      }
      let rest = bytes[prefix..].to_vec();
      self.len += rest.len();
      self.chunks.push_back(rest);
    } else if !bytes.is_empty() {
      self.len += bytes.len();
      self.chunks.push_back(bytes);
    }
  }

  fn drain(&mut self, mut count: usize, mut output: Option<&mut VecDeque<Vec<u8>>>) {
    while count > 0 {
      let Some(mut front) = self.chunks.pop_front() else { break };
      if count < front.len() {
        let rest = front.split_off(count);
        if let Some(ref mut out) = output {
          out.push_back(front);
        }
        self.chunks.push_front(rest);
        self.len -= count;
        count = 0;
      } else {
        let n = front.len();
        if let Some(ref mut out) = output {
          out.push_back(front);
        }
        self.len -= n;
        count -= n;
      }
    }
  }
}

struct SliceStream {
  source: Option<ByteStream>,
  start: i64,
  end: Option<i64>,
  absolute_end: Option<u64>,
  limit: Option<u64>,
  size: u64,
  tail: ByteQueue,
  ready: VecDeque<Vec<u8>>,
  done: bool,
}

impl Stream for SliceStream {
  type Item = FsResult<Vec<u8>>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(chunk) = this.ready.pop_front() {
      return Poll::Ready(Some(Ok(chunk)));
    }
    if this.done {
      return Poll::Ready(None);
    }
    loop {
      let Some(source) = this.source.as_mut() else {
        this.done = true;
        return Poll::Ready(None);
      };
      match source.as_mut().poll_next(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Some(Err(err))) => {
          this.done = true;
          this.source = None;
          return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None) => {
          this.done = true;
          this.source = None;
          if this.start < 0 {
            let (from, to) = clamp_range(Some(this.start), this.end, this.size);
            let count = to.saturating_sub(from).min(usize::MAX as u64) as usize;
            this.tail.drain(count, Some(&mut this.ready));
          }
          return Poll::Ready(this.ready.pop_front().map(Ok));
        }
        Poll::Ready(Some(Ok(chunk))) => {
          let position = this.size;
          this.size = this.size.saturating_add(chunk.len() as u64);
          let from = if this.start > 0 { (this.start as u64).saturating_sub(position) } else { 0 };
          let to = this.absolute_end.map_or(this.size, |ae| this.size.min(ae));
          let slice_from = from.min(chunk.len() as u64) as usize;
          let slice_to = to.saturating_sub(position).min(chunk.len() as u64) as usize;
          let bytes = if slice_from >= slice_to {
            Vec::new()
          } else if slice_from == 0 && slice_to == chunk.len() {
            chunk
          } else {
            chunk[slice_from..slice_to].to_vec()
          };
          let keep_u64 = if this.start < 0 {
            let start_off = this.size.saturating_sub(this.start.unsigned_abs());
            to.saturating_sub(start_off)
          } else {
            match this.end {
              Some(e) if e < 0 => e.unsigned_abs(),
              _ => 0,
            }
          };
          let keep = keep_u64.min(usize::MAX as u64) as usize;
          let emit = this.start >= 0;
          this.tail.retain_last(bytes, keep, emit.then_some(&mut this.ready));
          if this.limit.is_some_and(|lim| this.size >= lim) {
            this.done = true;
            this.source = None;
            return Poll::Ready(this.ready.pop_front().map(Ok));
          }
          if let Some(out) = this.ready.pop_front() {
            return Poll::Ready(Some(Ok(out)));
          }
        }
      }
    }
  }
}

pub(super) fn slice_stream(source: ByteStream, slice: SliceRange) -> ByteStream {
  let start = slice.start.unwrap_or(0);
  let end = slice.end;
  let absolute_end = end.filter(|&e| e >= 0).map(|e| e as u64);
  let limit = absolute_end.map(|ae| ae.saturating_add(if start < 0 { start.unsigned_abs() } else { 0 }));
  Box::pin(SliceStream { source: Some(source), start, end, absolute_end, limit, size: 0, tail: ByteQueue::default(), ready: VecDeque::new(), done: false })
}
