#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

macro_rules! pub_structs {
  ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* pub struct $name { $($(#[$fm])* pub $f: $t),* })*
  };
}

#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
macro_rules! priv_structs {
  ($($(#[$m:meta])* $vis:vis struct $name:ident { $($(#[$fm:meta])* $fvis:vis $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* $vis struct $name { $($(#[$fm])* $fvis $f: $t),* })*
  };
}

macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl std::error::Error for $ty {}
  };
  ($ty:ty, $s:ident => { $($pat:pat => $fmt:expr),* $(,)? }) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        match $s { $($pat => $fmt(f)),* }
      }
    }
    impl std::error::Error for $ty {}
  };
}

macro_rules! impl_disp {
  ($($ty:ty => |$s:ident, $f:ident| $b:expr;)*) => {
    $(impl std::fmt::Display for $ty { fn fmt(&$s, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { $b } })*
  };
}

macro_rules! impl_from_err {
  ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
    $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
  };
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}

#[doc(hidden)]
#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub mod builder;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod runtime;
#[doc(hidden)]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cordis_package_wasm::bridges as wasm_bridges;

#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub use builder::*;
pub use cli::*;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime::*;
