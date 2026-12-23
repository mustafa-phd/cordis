//! Bounded regular-file I/O helpers enforcing regular-file checks before and after
//! open (preventing FIFO hangs and directory reads) and explicit per-class byte caps.

use std::io::{self, ErrorKind, Read};
use std::path::Path;

/// Maximum size for `.env` files (1 MiB).
pub const MAX_ENV_FILE_BYTES: usize = 1024 * 1024;
/// Maximum size for YAML config files, overlays, and `Cargo.toml` manifests (4 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum size for WASM plugin manifests (1 MiB).
pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
/// Maximum size for ML-DSA-65 secret key files (64 KiB).
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
/// Maximum size for detached signature envelopes and ledger checkpoints (256 KiB).
pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
/// Maximum size for persisted integrity ledgers (16 MiB).
pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size for compiled WASM component binaries (64 MiB).
pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;

fn ensure_regular_file(meta: &std::fs::Metadata, display_path: &Path) -> io::Result<()> {
  if meta.is_file() { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidInput, format!("{}: not a regular file", display_path.display()))) }
}

fn ensure_within_limit(len: usize, max_bytes: usize, display_path: &Path) -> io::Result<()> {
  if len <= max_bytes { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidData, format!("{}: file exceeds maximum allowed size of {max_bytes} bytes", display_path.display()))) }
}

/// Reads at most `max_bytes` from a regular file at `target`, formatting diagnostics with `display_path`.
pub fn read_bounded_bytes_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  // Check metadata before open to avoid blocking on FIFOs.
  ensure_regular_file(&std::fs::metadata(target)?, display_path)?;
  let file = std::fs::File::open(target)?;
  ensure_regular_file(&file.metadata()?, display_path)?;
  let mut buf = Vec::new();
  file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf)?;
  ensure_within_limit(buf.len(), max_bytes, display_path)?;
  Ok(buf)
}

/// Reads at most `max_bytes` from a regular file at `path`.
pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  read_bounded_bytes_display(path, path, max_bytes)
}

/// Reads a UTF-8 regular file of at most `max_bytes` at `target`, formatting diagnostics with `display_path`.
pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  let buf = read_bounded_bytes_display(target, display_path, max_bytes)?;
  String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", display_path.display())))
}

/// Reads a UTF-8 regular file of at most `max_bytes` at `path`.
pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_string_display(path, path, max_bytes)
}

/// Asynchronously reads at most `max_bytes` from a regular file at `path`.
#[cfg(any(feature = "runtime", feature = "hmr"))]
pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  use tokio::io::AsyncReadExt;

  ensure_regular_file(&tokio::fs::metadata(path).await?, path)?;
  let file = tokio::fs::File::open(path).await?;
  ensure_regular_file(&file.metadata().await?, path)?;
  let mut buf = Vec::new();
  file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf).await?;
  ensure_within_limit(buf.len(), max_bytes, path)?;
  Ok(buf)
}

/// Asynchronously reads a UTF-8 regular file of at most `max_bytes` at `path`.
#[cfg(any(feature = "runtime", feature = "hmr"))]
pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
  let buf = read_bounded_bytes_async(path, max_bytes).await?;
  String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

#[cfg(feature = "runtime")]
pub(crate) fn ensure_parent(p: &Path) -> Result<(), String> {
  if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
    std::fs::create_dir_all(d).map_err(|e| format!("create dir: {e}"))?;
  }
  Ok(())
}

#[cfg(feature = "runtime")]
fn random_temp_sibling(p: &Path) -> Result<std::path::PathBuf, String> {
  let mut r = [0u8; 16];
  getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
  let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
  let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
  Ok(p.parent().filter(|d| !d.as_os_str().is_empty()).map_or_else(|| std::path::PathBuf::from(&name), |d| d.join(&name)))
}

#[cfg(feature = "runtime")]
fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> Result<(), String> {
  use std::io::Write;

  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(mode);
  }
  #[cfg(not(unix))]
  let _ = mode;
  let mut f = opts.open(p).map_err(|e| format!("create {lbl}: {e}"))?;
  if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
    drop(f);
    let _ = std::fs::remove_file(p);
    return Err(format!("write {lbl}: {e}"));
  }
  Ok(())
}

/// Writes a file atomically via a unique sibling temporary file with strict permissions,
/// rejecting symlink or directory destinations both with and without `force`.
#[cfg(feature = "runtime")]
pub(crate) fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> Result<(), String> {
  ensure_parent(p)?;
  match std::fs::symlink_metadata(p) {
    Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
    Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
    Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
    Ok(_) => {}
    Err(e) if e.kind() == ErrorKind::NotFound => {}
    Err(e) => return Err(format!("inspect {lbl}: {e}")),
  }
  let tmp = random_temp_sibling(p)?;
  create_and_write_file(&tmp, b, mode, "temp key")?;
  std::fs::rename(&tmp, p).map_err(|e| {
    let _ = std::fs::remove_file(&tmp);
    format!("replace {lbl}: {e}")
  })
}

/// Writes a file atomically via a unique sibling temporary file and rename,
/// refusing symlink or directory destinations.
#[cfg(feature = "runtime")]
pub(crate) fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
  write_file_atomic_with_mode(p, b, 0o644, lbl, true)
}
