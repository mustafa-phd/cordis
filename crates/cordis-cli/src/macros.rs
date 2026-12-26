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
macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}
pub(crate) fn ensure<E>(ok: bool, err: impl FnOnce() -> E) -> Result<(), E> {
  ok.then_some(()).ok_or_else(err)
}

static HASH_SEED: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0x9e37_79b9_7f4a_7c15_u64));

#[derive(Default, Clone, Copy)]
pub(crate) struct FxBuildHasher;

pub(crate) struct FxHasher(u64);

impl Default for FxHasher {
  #[inline]
  fn default() -> Self {
    Self(*HASH_SEED)
  }
}

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

impl FxHasher {
  #[inline]
  fn mix(&mut self, word: u64) {
    self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_K);
  }
}

impl std::hash::Hasher for FxHasher {
  #[inline]
  fn write(&mut self, bytes: &[u8]) {
    let (chunks, mut rem) = bytes.as_chunks::<8>();
    for c in chunks {
      self.mix(u64::from_ne_bytes(*c));
    }
    if rem.len() >= 4 {
      self.mix(u64::from(u32::from_ne_bytes([rem[0], rem[1], rem[2], rem[3]])));
      rem = &rem[4..];
    }
    if rem.len() >= 2 {
      self.mix(u64::from(u16::from_ne_bytes([rem[0], rem[1]])));
      rem = &rem[2..];
    }
    if let Some(&last) = rem.first() {
      self.mix(u64::from(last));
    }
  }
  #[inline]
  fn write_u8(&mut self, i: u8) {
    self.mix(u64::from(i));
  }
  #[inline]
  fn write_u16(&mut self, i: u16) {
    self.mix(u64::from(i));
  }
  #[inline]
  fn write_u32(&mut self, i: u32) {
    self.mix(u64::from(i));
  }
  #[inline]
  fn write_u64(&mut self, i: u64) {
    self.mix(i);
  }
  #[inline]
  fn write_usize(&mut self, i: usize) {
    self.mix(i as u64);
  }
  #[inline]
  fn finish(&self) -> u64 {
    self.0
  }
}

impl std::hash::BuildHasher for FxBuildHasher {
  type Hasher = FxHasher;
  #[inline]
  fn build_hasher(&self) -> FxHasher {
    FxHasher(*HASH_SEED)
  }
}

pub(crate) type FxHashMap<K, V> = std::collections::HashMap<K, V, FxBuildHasher>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) type FxHashSet<K> = std::collections::HashSet<K, FxBuildHasher>;

#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_u64(out: &mut String, mut n: u64) {
  let mut buf = [0u8; 20];
  let mut i = 20;
  loop {
    i -= 1;
    buf[i] = b'0' + (n % 10) as u8;
    n /= 10;
    if n == 0 {
      break;
    }
  }
  if let Ok(s) = std::str::from_utf8(&buf[i..]) {
    out.push_str(s);
  }
}

#[inline]
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn push_i64(out: &mut String, n: i64) {
  if n < 0 {
    out.push('-');
  }
  push_u64(out, n.unsigned_abs());
}
