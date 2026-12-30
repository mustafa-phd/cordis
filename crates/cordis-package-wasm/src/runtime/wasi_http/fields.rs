use super::{
  HOST_HEAP_BUDGET_ERR, HeaderError, MAX_HTTP_HEADER_NAME_BYTES, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES, MAX_WASI_HTTP_AUTHORITY_BYTES, MAX_WASI_HTTP_METHOD_BYTES,
  MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES, MAX_WASI_HTTP_SCHEME_BYTES, ReservedHeaderEntries,
};
use crate::runtime::store::{HostHeapBudget, HostHeapReservation};
use crate::wire::services::http::{
  HeaderValidationError, check_http_header_section_limits, is_forbidden_http_trailer, is_valid_http_token, validate_http_header_name, validate_http_header_value_bytes, with_ascii_lower,
};
use cordis_http::HttpHeaders;
use cordis_integrity::fxhash::{FxBuildHasher, FxHashMap};
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct FieldBucket {
  pub(super) values: Vec<Vec<u8>>,
  pub(super) bytes: usize,
}

pub(super) struct FieldsInner {
  pub(super) buckets: FxHashMap<String, FieldBucket>,
  pub(super) entry_count: usize,
  pub(super) total_bytes: usize,
  pub(super) reservation: HostHeapReservation,
}

pub(super) fn validate_header_name(name: &str) -> Result<(), HeaderError> {
  validate_http_header_name(name).map_err(|err| match err {
    HeaderValidationError::Forbidden => HeaderError::Forbidden,
    HeaderValidationError::InvalidSyntax | HeaderValidationError::ValueTooLarge => HeaderError::InvalidSyntax,
  })
}

pub(super) fn validate_header_value(value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
  match validate_http_header_value_bytes(value) {
    Ok(()) => Ok(Ok(())),
    Err(HeaderValidationError::ValueTooLarge) => Err(wasmtime::Error::msg("header value size limit exceeded")),
    Err(HeaderValidationError::InvalidSyntax | HeaderValidationError::Forbidden) => Ok(Err(HeaderError::InvalidSyntax)),
  }
}

#[inline]
pub(super) fn is_valid_header_value_within_limit(value: &[u8]) -> bool {
  validate_http_header_value_bytes(value).is_ok()
}

#[inline]
pub(super) fn is_valid_method_other(s: &str) -> bool {
  s.len() <= MAX_WASI_HTTP_METHOD_BYTES && is_valid_http_token(s)
}

#[inline]
pub(super) fn is_valid_scheme_str(s: &str) -> bool {
  !s.is_empty() && s.len() <= MAX_WASI_HTTP_SCHEME_BYTES && s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline]
pub(super) fn is_valid_path_with_query(p: &str) -> bool {
  p.len() <= MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES && !p.bytes().any(|b| b <= 0x20 || b == 0x7F) && (p.starts_with('/') || p == "*")
}

#[inline]
pub(super) fn is_valid_authority(a: &str) -> bool {
  !a.is_empty() && a.len() <= MAX_WASI_HTTP_AUTHORITY_BYTES && !a.contains('@') && !a.bytes().any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'?' | b'#' | b'\\'))
}

impl FieldsInner {
  fn new(budget: &HostHeapBudget) -> Self {
    Self { buckets: FxHashMap::default(), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }
  }
  pub(super) fn with_capacity(cap: usize, budget: &HostHeapBudget) -> Self {
    Self { buckets: FxHashMap::with_capacity_and_hasher(cap, FxBuildHasher::new()), entry_count: 0, total_bytes: 0, reservation: budget.empty_reservation() }
  }
  pub(super) fn check_header_limits(count: usize, total: usize) -> wasmtime::Result<()> {
    check_http_header_section_limits(count, total).map_err(wasmtime::Error::msg)
  }
  pub(super) fn append_borrowed(&mut self, name: &str, value: &[u8]) -> wasmtime::Result<Result<(), HeaderError>> {
    if let Err(err) = validate_header_name(name) {
      return Ok(Err(err));
    }
    if let Err(err) = validate_header_value(value)? {
      return Ok(Err(err));
    }
    let add = name.len().saturating_add(value.len());
    let next = self.total_bytes.checked_add(add).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    Self::check_header_limits(self.entry_count + 1, next)?;
    if !self.reservation.try_grow(add) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    let val = value.to_vec();
    with_ascii_lower(name, |lower| {
      if let Some(bucket) = self.buckets.get_mut(lower) {
        bucket.values.push(val);
        bucket.bytes = bucket.bytes.saturating_add(add);
      } else {
        self.buckets.insert(lower.to_owned(), FieldBucket { values: vec![val], bytes: add });
      }
    });
    self.entry_count += 1;
    self.total_bytes = next;
    Ok(Ok(()))
  }
  pub(super) fn delete_validated_lower(&mut self, lower: &str) {
    if let Some(bucket) = self.buckets.remove(lower) {
      self.entry_count = self.entry_count.saturating_sub(bucket.values.len());
      self.total_bytes = self.total_bytes.saturating_sub(bucket.bytes);
      self.reservation.shrink(bucket.bytes);
    }
  }
  pub(super) fn get(&self, name: &str) -> Vec<Vec<u8>> {
    if name.len() > MAX_HTTP_HEADER_NAME_BYTES {
      return Vec::new();
    }
    with_ascii_lower(name, |l| self.buckets.get(l).map(|b| b.values.clone())).unwrap_or_default()
  }
  pub(super) fn has(&self, name: &str) -> bool {
    name.len() <= MAX_HTTP_HEADER_NAME_BYTES && with_ascii_lower(name, |l| self.buckets.contains_key(l))
  }
  fn clone_exact(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    let reservation = budget.try_reserve(self.total_bytes).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
    Ok(Self { buckets: self.buckets.clone(), entry_count: self.entry_count, total_bytes: self.total_bytes, reservation })
  }
  fn push_bucket(&mut self, key: String, val: Vec<u8>, add: usize) {
    match self.buckets.entry(key) {
      std::collections::hash_map::Entry::Occupied(mut occ) => {
        let b = occ.get_mut();
        b.values.push(val);
        b.bytes = b.bytes.saturating_add(add);
      }
      std::collections::hash_map::Entry::Vacant(vac) => {
        vac.insert(FieldBucket { values: vec![val], bytes: add });
      }
    }
    self.entry_count += 1;
    self.total_bytes = self.total_bytes.saturating_add(add);
  }
  fn from_entries_unchecked_immutable(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    let (mut inner, mut planned_count, mut planned_bytes) = (Self::with_capacity(entries.len().min(MAX_HTTP_HEADERS), budget), 0usize, 0usize);
    for (k, v) in &entries {
      let next = planned_bytes.saturating_add(k.len().saturating_add(v.len()));
      if planned_count >= MAX_HTTP_HEADERS || next > MAX_HTTP_TOTAL_HEADER_BYTES {
        break;
      }
      (planned_count, planned_bytes) = (planned_count + 1, next);
    }
    let batch_reserved = inner.reservation.try_grow(planned_bytes);
    inner.push_lower_entries(entries.into_iter().take(planned_count), !batch_reserved);
    inner
  }
  fn from_reserved_entries_immutable(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    let mut inner = Self { buckets: FxHashMap::with_capacity_and_hasher(entries.len().min(MAX_HTTP_HEADERS), FxBuildHasher::new()), entry_count: 0, total_bytes: 0, reservation };
    inner.push_lower_entries(entries, false);
    inner
  }
  pub(super) fn prepare_append_validated_lower(&self, lower_len: usize, value_len: usize, budget: &HostHeapBudget) -> wasmtime::Result<(usize, HostHeapReservation)> {
    let add = lower_len.saturating_add(value_len);
    let next = self.total_bytes.checked_add(add).ok_or_else(|| wasmtime::Error::msg("header section size overflow"))?;
    Self::check_header_limits(self.entry_count + 1, next)?;
    let res = budget.try_reserve(add).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
    Ok((add, res))
  }
  pub(super) fn push_reserved_lower(&mut self, lower: String, value: Vec<u8>, add: usize, delta_res: HostHeapReservation) {
    self.reservation.absorb(delta_res);
    self.push_bucket(lower, value, add);
  }
  pub(super) fn prepare_set_validated_lower(&self, lower: &str, new_count: usize, added_bytes: usize, budget: &HostHeapBudget) -> wasmtime::Result<HostHeapReservation> {
    let (rc, rb) = self.buckets.get(lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
    let (nc, nt) = (self.entry_count.saturating_sub(rc).saturating_add(new_count), self.total_bytes.saturating_sub(rb).saturating_add(added_bytes));
    Self::check_header_limits(nc, nt)?;
    budget.try_reserve(nt.saturating_sub(self.total_bytes)).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))
  }
  pub(super) fn set_validated_lower(&mut self, lower: String, values: Vec<Vec<u8>>, added_bytes: usize, delta_res: HostHeapReservation) {
    let (rc, rb) = self.buckets.get(&lower).map_or((0, 0), |b| (b.values.len(), b.bytes));
    let (nc, nt) = (self.entry_count.saturating_sub(rc).saturating_add(values.len()), self.total_bytes.saturating_sub(rb).saturating_add(added_bytes));
    self.reservation.absorb(delta_res);
    if self.reservation.bytes() > nt {
      self.reservation.shrink(self.reservation.bytes() - nt);
    }
    if values.is_empty() {
      self.buckets.remove(&lower);
    } else {
      self.buckets.insert(lower, FieldBucket { values, bytes: added_bytes });
    }
    (self.entry_count, self.total_bytes) = (nc, nt);
  }
  fn clone_sanitized(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    let mut out = Self::with_capacity(self.buckets.len().min(MAX_HTTP_HEADERS), budget);
    self.for_each_valid_entry(true, |k, v| {
      if out.entry_count >= MAX_HTTP_HEADERS {
        return Ok(false);
      }
      let add = k.len().saturating_add(v.len());
      if out.total_bytes.checked_add(add).is_none_or(|n| n > MAX_HTTP_TOTAL_HEADER_BYTES) {
        return Ok(true);
      }
      if !out.reservation.try_grow(add) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      out.push_bucket(k.to_owned(), v.to_vec(), add);
      Ok(true)
    })?;
    Ok(out)
  }
  fn into_entries(self, already_sanitized: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    let _ = self.drain_entries::<()>(|k, v| {
      if already_sanitized || (validate_header_name(&k).is_ok() && is_valid_header_value_within_limit(&v)) {
        out.push((k, v));
      }
      Ok(())
    });
    out
  }
  fn snapshot_entries(&self, sanitize: bool) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    let _ = self.for_each_valid_entry::<()>(sanitize, |k, v| {
      out.push((k.to_owned(), v.to_vec()));
      Ok(true)
    });
    out
  }
  fn push_lower_entries(&mut self, entries: impl IntoIterator<Item = (String, Vec<u8>)>, reserve_each: bool) {
    for (mut k, v) in entries {
      let add = k.len().saturating_add(v.len());
      if reserve_each && !self.reservation.try_grow(add) {
        break;
      }
      if k.bytes().any(|b| b.is_ascii_uppercase()) {
        k.make_ascii_lowercase();
      }
      self.push_bucket(k, v, add);
    }
  }
  pub(super) fn for_each_valid_entry<'a, E>(&'a self, sanitize: bool, mut visit: impl FnMut(&'a str, &'a [u8]) -> Result<bool, E>) -> Result<(), E> {
    for (k, bucket) in &self.buckets {
      if sanitize && validate_header_name(k).is_err() {
        continue;
      }
      for v in &bucket.values {
        if sanitize && !is_valid_header_value_within_limit(v) {
          continue;
        }
        if !visit(k, v)? {
          return Ok(());
        }
      }
    }
    Ok(())
  }
  pub(super) fn drain_entries<E>(self, mut visit: impl FnMut(String, Vec<u8>) -> Result<(), E>) -> Result<(), E> {
    for (k, bucket) in self.buckets {
      let (mut key, mut it) = (Some(k), bucket.values.into_iter().peekable());
      while let Some(v) = it.next() {
        if let Some(k_owned) = if it.peek().is_some() { key.clone() } else { key.take() } {
          visit(k_owned, v)?;
        }
      }
    }
    Ok(())
  }
}

pub(super) enum FieldsStorage {
  Owned(FieldsInner),
  Shared(Arc<FieldsInner>),
}

impl FieldsStorage {
  pub(super) fn into_owned_or_arc(self) -> Result<FieldsInner, Arc<FieldsInner>> {
    match self {
      Self::Owned(inner) => Ok(inner),
      Self::Shared(arc) => Arc::try_unwrap(arc),
    }
  }
}

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiHttpFields {
  pub(super) storage: FieldsStorage,
  pub(super) mutable: bool,
  pub(super) sanitized: bool,
}

impl WasiHttpFields {
  pub(super) fn new_mutable(budget: &HostHeapBudget) -> Self {
    Self::from_sanitized_owned(FieldsInner::new(budget))
  }
  pub(super) fn from_sanitized_owned(inner: FieldsInner) -> Self {
    Self { storage: FieldsStorage::Owned(inner), mutable: true, sanitized: true }
  }
  pub(super) fn from_immutable_entries(entries: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_entries_unchecked_immutable(entries, budget)), mutable: false, sanitized: false }
  }
  pub(super) fn from_reserved_immutable_entries(entries: Vec<(String, Vec<u8>)>, reservation: HostHeapReservation) -> Self {
    Self { storage: FieldsStorage::Owned(FieldsInner::from_reserved_entries_immutable(entries, reservation)), mutable: false, sanitized: false }
  }
  pub(super) fn inner(&self) -> &FieldsInner {
    match &self.storage {
      FieldsStorage::Owned(i) => i,
      FieldsStorage::Shared(a) => a,
    }
  }
  pub(super) fn clone_mutable(&self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    Ok(Self::from_sanitized_owned(if self.sanitized { self.inner().clone_exact(budget)? } else { self.inner().clone_sanitized(budget)? }))
  }
  pub(super) fn into_owned_mutable(self, budget: &HostHeapBudget) -> wasmtime::Result<Self> {
    match self.storage {
      FieldsStorage::Owned(i) if self.sanitized => Ok(Self::from_sanitized_owned(i)),
      _ => self.clone_mutable(budget),
    }
  }
  pub(super) fn snapshot(&self, budget: &HostHeapBudget) -> wasmtime::Result<Vec<(String, Vec<u8>)>> {
    let _reservation = budget.try_reserve(self.inner().total_bytes).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
    Ok(self.inner().snapshot_entries(false))
  }
  pub(super) fn share_immutable(&mut self, budget: &HostHeapBudget) -> Self {
    let arc = match &mut self.storage {
      FieldsStorage::Shared(arc) => Arc::clone(arc),
      FieldsStorage::Owned(inner) => {
        let arc = Arc::new(std::mem::replace(inner, FieldsInner::new(budget)));
        self.storage = FieldsStorage::Shared(Arc::clone(&arc));
        self.mutable = false;
        arc
      }
    };
    Self { storage: FieldsStorage::Shared(arc), mutable: false, sanitized: self.sanitized }
  }
  pub(super) fn into_sanitized_entries(self, budget: &HostHeapBudget) -> wasmtime::Result<ReservedHeaderEntries> {
    let (entries, mut reservation) = match self.storage.into_owned_or_arc() {
      Ok(mut inner) => {
        let reservation = inner.reservation.take();
        (inner.into_entries(self.sanitized), reservation)
      }
      Err(arc) => {
        let reservation = budget.try_reserve(arc.total_bytes).ok_or_else(|| wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))?;
        (arc.snapshot_entries(!self.sanitized), reservation)
      }
    };
    if !self.sanitized {
      let kept: usize = entries.iter().map(|(k, v)| k.len().saturating_add(v.len())).sum();
      reservation.shrink(reservation.bytes().saturating_sub(kept));
    }
    Ok((entries, reservation))
  }
}

fn sanitize_inbound_trailers_iter<T>(
  iter: impl IntoIterator<Item = T>, cap_hint: usize, budget: &HostHeapBudget, as_pair: impl Fn(&T) -> (&str, &[u8]), into_owned: impl Fn(T) -> (String, Vec<u8>),
) -> wasmtime::Result<Option<WasiHttpFields>> {
  let mut reservation = budget.empty_reservation();
  let mut kept = Vec::with_capacity(cap_hint.min(MAX_HTTP_HEADERS));
  let mut total_bytes = 0usize;
  for item in iter {
    let (k, v) = as_pair(&item);
    if validate_header_name(k).is_err() || is_forbidden_http_trailer(k) || !is_valid_header_value_within_limit(v) {
      continue;
    }
    let add = k.len().saturating_add(v.len());
    let next_total = total_bytes.saturating_add(add);
    if kept.len() >= MAX_HTTP_HEADERS || next_total > MAX_HTTP_TOTAL_HEADER_BYTES {
      break;
    }
    if !reservation.try_grow(add) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    total_bytes = next_total;
    kept.push(into_owned(item));
  }
  if kept.is_empty() {
    return Ok(None);
  }
  Ok(Some(WasiHttpFields::from_reserved_immutable_entries(kept, reservation)))
}

pub(super) fn sanitize_inbound_trailers(raw: Vec<(String, Vec<u8>)>, budget: &HostHeapBudget) -> wasmtime::Result<Option<WasiHttpFields>> {
  let cap = raw.len();
  sanitize_inbound_trailers_iter(raw, cap, budget, |(k, v)| (k.as_str(), v.as_slice()), |p| p)
}

pub(super) fn sanitize_inbound_http_headers_trailers(hdrs: &HttpHeaders, budget: &HostHeapBudget) -> wasmtime::Result<Option<WasiHttpFields>> {
  if hdrs.is_empty() {
    return Ok(None);
  }
  sanitize_inbound_trailers_iter(hdrs.iter(), hdrs.len(), budget, |(k, v)| (k, v.as_bytes()), |(k, v)| (k.to_owned(), v.as_bytes().to_vec()))
}
