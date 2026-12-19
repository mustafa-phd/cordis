use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use serde::{Deserialize, Serialize};

use crate::entry::ReadOptions;
use crate::error::FsResult;
use crate::provider::ByteStream;

/// A Blob-style slice range `[start, end)` with optional signed bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceRange {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

impl SliceRange {
    pub fn into_read_options(self) -> ReadOptions {
        ReadOptions {
            start: self.start,
            end: self.end,
            if_match: None,
        }
    }
}

fn max_length(slice: SliceRange) -> Option<u64> {
    let start = slice.start.unwrap_or(0);
    match slice.end {
        None => {
            if start < 0 {
                Some(start.unsigned_abs())
            } else {
                None // Infinity
            }
        }
        Some(end) => {
            if start >= 0 {
                if end < 0 {
                    None // Infinity
                } else {
                    Some((end - start).max(0) as u64)
                }
            } else if end < 0 {
                Some((end.saturating_sub(start)).max(0) as u64)
            } else {
                Some(start.unsigned_abs().min(end as u64))
            }
        }
    }
}

fn make_range(start: i64, end: Option<i64>) -> SliceRange {
    SliceRange {
        start: if start != 0 { Some(start) } else { None },
        end,
    }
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
            return Some(make_range(new_start, new_end));
        }
        if to.unwrap_or(0) <= 0 && end.unwrap_or(0) <= 0 {
            let suffix = to.unwrap_or(0).saturating_add(end.unwrap_or(0));
            return Some(make_range(from.saturating_add(start), Some(suffix)));
        }
    }
    if from < 0 && start < 0 && to.is_none() && end.is_none() {
        return Some(make_range(from.max(start), None));
    }
    None
}

/// Appends a slice relative to the last one, without reading the file.
pub fn append_slice(slices: &[SliceRange], start: i64, end: Option<i64>) -> Vec<SliceRange> {
    if start == 0 && end.is_none() {
        return slices.to_vec();
    }
    let next = make_range(start, end);
    let last = slices.last().copied();
    let available = last.and_then(max_length);
    let empty_next = max_length(next) == Some(0);
    let empty_last = available == Some(0);
    let past_end = start >= 0 && available.is_some_and(|avail| (start as u64) >= avail);
    if empty_next || empty_last || past_end {
        return vec![SliceRange {
            start: None,
            end: Some(0),
        }];
    }
    if let Some(last_slice) = last {
        if let Some(merged) = merge(last_slice, start, end) {
            let mut out = slices[..slices.len() - 1].to_vec();
            out.push(merged);
            return out;
        }
    }
    let mut out = slices.to_vec();
    out.push(next);
    out
}

fn offset(index: i64, size: u64) -> u64 {
    if index < 0 {
        let abs = index.unsigned_abs();
        size.saturating_sub(abs)
    } else {
        (index as u64).min(size)
    }
}

/// Resolves a chain of slices against the known byte length `size` into a single non-negative range.
pub fn resolve_slices(slices: &[SliceRange], size: u64) -> SliceRange {
    let mut start: u64 = 0;
    let mut length: u64 = size;
    for &slice in slices {
        let from = offset(slice.start.unwrap_or(0), length);
        let to = match slice.end {
            Some(e) => offset(e, length),
            None => length,
        };
        start = start.saturating_add(from);
        length = to.saturating_sub(from);
    }
    let s = start.min(i64::MAX as u64) as i64;
    let e = start.saturating_add(length).min(i64::MAX as u64) as i64;
    make_range(s, Some(e))
}

#[derive(Default)]
struct ByteQueue {
    chunks: VecDeque<Vec<u8>>,
    length: usize,
}

impl ByteQueue {
    fn retain_last(
        &mut self,
        bytes: &[u8],
        capacity: usize,
        emit: Option<&mut Vec<Vec<u8>>>,
    ) -> usize {
        let total = self.length.saturating_add(bytes.len());
        let excess = total.saturating_sub(capacity);
        let prefix = excess.saturating_sub(self.length);
        let mut emitted = emit;
        self.drain(excess, emitted.as_deref_mut());
        if prefix > 0 {
            if let Some(out) = emitted {
                out.push(bytes[..prefix].to_vec());
            }
        }
        if prefix < bytes.len() {
            let tail = bytes[prefix..].to_vec();
            self.length += tail.len();
            self.chunks.push_back(tail);
        }
        excess
    }

    fn drain(&mut self, mut count: usize, mut out: Option<&mut Vec<Vec<u8>>>) {
        while count > 0 {
            let Some(mut front) = self.chunks.pop_front() else {
                break;
            };
            if count < front.len() {
                let rest = front.split_off(count);
                if let Some(ref mut vec) = out {
                    vec.push(front);
                }
                self.chunks.push_front(rest);
                self.length -= count;
                count = 0;
            } else {
                let len = front.len();
                if let Some(ref mut vec) = out {
                    vec.push(front);
                }
                self.length -= len;
                count -= len;
            }
        }
    }
}

struct SlicedStream {
    source: ByteStream,
    start: i64,
    end: Option<i64>,
    absolute_end: Option<u64>,
    limit: Option<u64>,
    size: u64,
    tail: ByteQueue,
    pending: VecDeque<Vec<u8>>,
    finished: bool,
}

impl Stream for SlicedStream {
    type Item = FsResult<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some(chunk) = this.pending.pop_front() {
                if !chunk.is_empty() {
                    return Poll::Ready(Some(Ok(chunk)));
                }
                continue;
            }
            if this.finished {
                return Poll::Ready(None);
            }

            match this.source.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    if this.start < 0 {
                        let end_off = match this.end {
                            Some(e) => offset(e, this.size),
                            None => this.size,
                        };
                        let start_off = offset(this.start, this.size);
                        let drain_len = end_off.saturating_sub(start_off) as usize;
                        let mut out = Vec::new();
                        this.tail.drain(drain_len, Some(&mut out));
                        this.pending.extend(out);
                    }
                    continue;
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let position = this.size;
                    this.size = this.size.saturating_add(chunk.len() as u64);

                    let from = if this.start > 0 {
                        (this.start as u64)
                            .saturating_sub(position)
                            .min(chunk.len() as u64) as usize
                    } else {
                        0
                    };
                    let to_abs = match this.absolute_end {
                        Some(ae) => this.size.min(ae),
                        None => this.size,
                    };
                    let to_rel = to_abs.saturating_sub(position).min(chunk.len() as u64) as usize;
                    let slice = if from < to_rel {
                        &chunk[from..to_rel]
                    } else {
                        &[]
                    };

                    let keep = if this.start < 0 {
                        to_abs.saturating_sub(offset(this.start, this.size)) as usize
                    } else {
                        match this.end {
                            Some(e) if e < 0 => e.unsigned_abs() as usize,
                            _ => 0,
                        }
                    };

                    if this.start >= 0 {
                        let mut out = Vec::new();
                        this.tail.retain_last(slice, keep, Some(&mut out));
                        this.pending.extend(out);
                    } else {
                        this.tail.retain_last(slice, keep, None);
                    }

                    if let Some(lim) = this.limit {
                        if this.size >= lim {
                            this.finished = true;
                        }
                    }
                }
            }
        }
    }
}

/// Applies one Blob-style slice to a sequential [`ByteStream`].
pub fn slice_stream(source: ByteStream, slice: SliceRange) -> ByteStream {
    let start = slice.start.unwrap_or(0);
    let end = slice.end;
    let absolute_end = end.and_then(|e| if e >= 0 { Some(e as u64) } else { None });
    let limit = absolute_end.map(|ae| {
        if start < 0 {
            ae.saturating_add(start.unsigned_abs())
        } else {
            ae
        }
    });
    Box::pin(SlicedStream {
        source,
        start,
        end,
        absolute_end,
        limit,
        size: 0,
        tail: ByteQueue::default(),
        pending: VecDeque::new(),
        finished: false,
    })
}
