use alloc::{boxed::Box, collections::BTreeMap};
use core::{
  any::{Any, TypeId},
  fmt,
};

trait AnyClone: Any + Send + Sync {
  fn clone_box(&self) -> Box<dyn AnyClone>;
  fn as_any(&self) -> &dyn Any;
  fn as_any_mut(&mut self) -> &mut dyn Any;
  fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

impl<T: Clone + Send + Sync + 'static> AnyClone for T {
  fn clone_box(&self) -> Box<dyn AnyClone> {
    Box::new(self.clone())
  }
  fn as_any(&self) -> &dyn Any {
    self
  }
  fn as_any_mut(&mut self) -> &mut dyn Any {
    self
  }
  fn into_any(self: Box<Self>) -> Box<dyn Any> {
    self
  }
}

/// Type-erased per-request extensions map keyed by [`TypeId`].
///
/// Allocates lazily on first insertion so empty requests incur zero heap overhead.
#[derive(Default)]
pub struct Extensions {
  map: BTreeMap<TypeId, Box<dyn AnyClone>>,
}

impl Extensions {
  #[inline]
  pub const fn new() -> Self {
    Self { map: BTreeMap::new() }
  }
  pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
    self.map.insert(TypeId::of::<T>(), Box::new(val)).and_then(|prev| prev.into_any().downcast::<T>().ok().map(|b| *b))
  }
  #[inline]
  pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
    self.map.get(&TypeId::of::<T>())?.as_ref().as_any().downcast_ref::<T>()
  }
  #[inline]
  pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
    self.map.get_mut(&TypeId::of::<T>())?.as_mut().as_any_mut().downcast_mut::<T>()
  }
  pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
    self.map.remove(&TypeId::of::<T>()).and_then(|v| v.into_any().downcast::<T>().ok().map(|b| *b))
  }
  #[inline]
  pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
    self.map.contains_key(&TypeId::of::<T>())
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.map.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.map.is_empty()
  }
  pub fn clear(&mut self) {
    self.map.clear();
  }
}

impl Clone for Extensions {
  fn clone(&self) -> Self {
    Self { map: self.map.iter().map(|(&id, v)| (id, v.as_ref().clone_box())).collect() }
  }
}

impl fmt::Debug for Extensions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Extensions").field("len", &self.len()).finish()
  }
}
