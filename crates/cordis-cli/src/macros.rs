macro_rules! pub_structs {
  ($($(#[$m:meta])* pub struct $name:ident $(<$($lt:lifetime),*>)? { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* pub struct $name $(<$($lt),*>)? { $($(#[$fm])* pub $f: $t),* })*
  };
}
macro_rules! priv_structs {
  ($($(#[$m:meta])* $vis:vis struct $name:ident $(<$($lt:lifetime),* $(, $tp:ident $(: $tb:path)?)*>)? { $($(#[$fm:meta])* $fvis:vis $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* $vis struct $name $(<$($lt),* $(, $tp $(: $tb)?)*>)? { $($(#[$fm])* $fvis $f: $t),* })*
  };
}
macro_rules! pub_enums {
  ($($(#[$m:meta])* pub enum $name:ident $(<$($lt:lifetime),*>)? { $($body:tt)* })*) => {
    $($(#[$m])* pub enum $name $(<$($lt),*>)? { $($body)* })*
  };
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
macro_rules! priv_enums {
  ($($(#[$m:meta])* $vis:vis enum $name:ident $(<$($lt:lifetime),*>)? { $($body:tt)* })*) => {
    $($(#[$m])* $vis enum $name $(<$($lt),*>)? { $($body)* })*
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
macro_rules! impl_default {
  ($($(#[$m:meta])* $ty:ty => $body:expr;)*) => {
    $($(#[$m])* impl Default for $ty { fn default() -> Self { $body } })*
  };
}
macro_rules! str_enum {
  ($(#[$a:meta])* pub enum $n:ident { $($(#[$va:meta])* $v:ident => $s:literal $(| $al:literal)*),* $(,)? } err: $em:literal) => {
    $(#[$a])* pub enum $n { $($(#[$va])* $v),* }
    impl $n {
      pub fn parse(raw: &str) -> Result<Self, String> {
        let t = raw.trim();
        $(if t.eq_ignore_ascii_case($s) $(|| t.eq_ignore_ascii_case($al))* { return Ok(Self::$v); })*
        Err(format!("{} \"{}\"", $em, t.to_ascii_lowercase()))
      }
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
    }
    impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
  };
}
macro_rules! consts {
  ($($vis:vis $name:ident : $ty:ty = $val:expr;)*) => { $($vis const $name: $ty = $val;)* };
}
macro_rules! fns {
  ($($item:item)*) => { $($item)* };
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}
pub(crate) fn ensure<E>(ok: bool, err: impl FnOnce() -> E) -> Result<(), E> {
  ok.then_some(()).ok_or_else(err)
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
pub(crate) async fn blocking<T: Send + 'static, E: Send + 'static>(f: impl FnOnce() -> Result<T, E> + Send + 'static, on_join: impl FnOnce(tokio::task::JoinError) -> E) -> Result<T, E> {
  tokio::task::spawn_blocking(f).await.map_err(on_join)?
}
#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_u64(out: &mut String, n: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(n, &mut buf)) {
    out.push_str(s);
  }
}
#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_i64(out: &mut String, n: i64) {
  let mut buf = [0u8; 21];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut buf)) {
    out.push_str(s);
  }
}
