//! Feature-gated server middlewares: `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`.

#[cfg(all(not(target_arch = "wasm32"), any(feature = "acl", feature = "cors", feature = "rate-limit")))]
macro_rules! on_request {
  ($ctx:expr, $f:expr) => {
    $ctx.on_cascade_async::<crate::ServerRequestEvent, _>($f, Default::default())
  };
}

#[cfg(any(feature = "forwarded", all(not(target_arch = "wasm32"), feature = "cors")))]
#[inline]
pub(super) fn parse_port_bytes(bytes: &[u8]) -> Option<u16> {
  if bytes.is_empty() || bytes.len() > 5 {
    return None;
  }
  let mut port = 0u32;
  for &b in bytes {
    let d = b.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    port = port * 10 + d as u32;
  }
  u16::try_from(port).ok()
}

#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "cors")]
pub mod cors;
#[cfg(feature = "forwarded")]
pub mod forwarded;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "static-files")]
pub mod static_files;
