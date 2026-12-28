pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];
#[inline]
pub fn strip_query_and_fragment(path: &str) -> &str {
  let s = path.split('#').next().unwrap_or(path);
  s.split('?').next().unwrap_or(s)
}
#[inline]
pub(crate) fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
  let (sb, xb) = (s.as_bytes(), suffix.as_bytes());
  sb.len() >= xb.len() && sb[sb.len() - xb.len()..].eq_ignore_ascii_case(xb)
}
pub fn find_forbidden_native_extension(path: &str) -> Option<&'static str> {
  let clean = strip_query_and_fragment(path).trim();
  FORBIDDEN_NATIVE_EXTENSIONS.iter().copied().find(|ext| ends_with_ascii_ci(clean, ext))
}
#[inline]
pub fn is_forbidden_native_extension(path: &str) -> bool {
  find_forbidden_native_extension(path).is_some()
}
#[inline]
pub fn is_wasm_path(path: &str) -> bool {
  ends_with_ascii_ci(strip_query_and_fragment(path).trim(), ".wasm")
}
