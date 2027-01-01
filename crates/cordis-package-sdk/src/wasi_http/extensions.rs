//! Lazy, `#![no_std]` + `alloc` typed extension map for [`Request`](super::Request).

use alloc::{boxed::Box, rc::Rc};
use cordis_integrity::{HeapTable, fxhash::fx_hash_one};
use core::{
  any::{Any, TypeId},
  fmt,
};

/// Typed per-request extension map with O(1) lookup, insertion, and removal.
///
/// Allocates no heap memory while empty and clones stored `Rc` handles in O(1).
#[derive(Clone, Default)]
pub struct Extensions {
  map: Option<Box<HeapTable<TypeId, Rc<dyn Any>>>>,
}

impl Extensions {
  /// Creates an empty [`Extensions`] map without allocating.
  #[inline]
  pub const fn new() -> Self {
    Self { map: None }
  }

  /// Inserts a typed value, returning the previous value of the same type if one existed.
  pub fn insert<T: 'static>(&mut self, val: T) -> Option<Rc<T>> {
    let id = TypeId::of::<T>();
    let map = self.map.get_or_insert_with(|| Box::new(HeapTable::with_seed(0)));
    map.upsert_by_hash(fx_hash_one(&id), |k| *k == id, || id, Rc::new(val), true).0.and_then(|prev| prev.downcast::<T>().ok())
  }

  /// Returns a shared reference to the stored value of type `T`, if present.
  #[inline]
  pub fn get<T: 'static>(&self) -> Option<&T> {
    let id = TypeId::of::<T>();
    self.map.as_ref()?.get_by_hash(fx_hash_one(&id), |k| *k == id).and_then(|v| v.downcast_ref::<T>())
  }

  /// Removes and returns the stored value of type `T`, if present.
  pub fn remove<T: 'static>(&mut self) -> Option<Rc<T>> {
    let id = TypeId::of::<T>();
    self.map.as_mut()?.remove_by_hash(fx_hash_one(&id), |k| *k == id).and_then(|prev| prev.downcast::<T>().ok())
  }

  /// Returns `true` if a value of type `T` is currently stored.
  #[inline]
  pub fn contains<T: 'static>(&self) -> bool {
    let id = TypeId::of::<T>();
    self.map.as_ref().is_some_and(|m| m.get_by_hash(fx_hash_one(&id), |k| *k == id).is_some())
  }

  /// Returns the number of stored extensions.
  #[inline]
  pub fn len(&self) -> usize {
    self.map.as_ref().map_or(0, |m| m.len())
  }

  /// Returns `true` if no extensions are stored.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Removes all stored extensions and releases any backing allocation.
  #[inline]
  pub fn clear(&mut self) {
    self.map = None;
  }
}

impl fmt::Debug for Extensions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Extensions").field("len", &self.len()).finish()
  }
}
