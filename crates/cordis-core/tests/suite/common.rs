#![allow(dead_code)]

use cordis_core::{Component, CoreError, CoreErrorKind, EffectOutput, FiberError, FiberErrorCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;

#[macro_export]
macro_rules! define_event {
  ($vis:vis $name:ident, $event_name:literal, $mode:ty, $payload:ty, $output:ty) => {
    $vis struct $name;
    impl cordis_core::EventKey for $name {
      const NAME: &'static str = $event_name;
      type Mode = $mode;
      type Payload = $payload;
      type Output = $output;
    }
  };
  ($vis:vis $name:ident, $event_name:literal, $mode:ty, $payload:ty) => {
    $crate::define_event!($vis $name, $event_name, $mode, $payload, ());
  };
}

#[macro_export]
macro_rules! define_service {
  ($vis:vis $name:ident, $svc_name:literal) => {
    $vis struct $name;
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = ();
    }
  };
  ($vis:vis $name:ident, $svc_name:literal, Metadata = $meta:ty) => {
    $vis struct $name;
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = $meta;
    }
  };
  ($vis:vis $name:ident($inner:ty), $svc_name:literal) => {
    $vis struct $name(#[allow(dead_code)] $inner);
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = ();
    }
  };
  ($vis:vis $name:ident($inner:ty), $svc_name:literal, Metadata = $meta:ty) => {
    $vis struct $name(#[allow(dead_code)] $inner);
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = $meta;
    }
  };
}

pub(crate) fn noop_component(name: &str) -> Component {
  Component::new(|_ctx| Ok(EffectOutput::None)).with_name(name)
}

pub(crate) fn assert_fiber_error(err: &CoreError, expected_code: FiberErrorCode) -> &FiberError {
  match err.kind() {
    CoreErrorKind::Fiber(fe) => {
      assert_eq!(fe.code, expected_code, "expected FiberError({expected_code:?}), got {fe:?}");
      fe
    }
    other => panic!("expected CoreErrorKind::Fiber({expected_code:?}), got {other:?}"),
  }
}

pub(crate) fn postcard_roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) -> T {
  let bytes = cordis_integrity::codec::encode_postcard(value).expect("serialize with postcard");
  let decoded: T = cordis_integrity::codec::decode_postcard(&bytes).expect("deserialize with postcard");
  assert_eq!(&decoded, value);
  decoded
}

pub(crate) fn strings(items: &[&str]) -> Vec<String> {
  items.iter().map(|s| (*s).to_owned()).collect()
}
