use serde::{Deserialize, Serialize};

/// Package manager agent parsed from `npm_config_user_agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageYarnAgent {
    pub name: String,
    pub version: Option<String>,
}

/// Parses `npm_config_user_agent` (e.g. `"yarn/1.22.19 npm/? node/v22.0.0"`)
/// matching `which-pm-runs`.
pub fn parse_user_agent(user_agent: &str) -> Option<StageYarnAgent> {
    let first = user_agent.split_whitespace().next()?;
    let (name, version) = first.split_once('/')?;
    if name.is_empty() {
        return None;
    }
    Some(StageYarnAgent {
        name: name.to_string(),
        version: if version.is_empty() {
            None
        } else {
            Some(version.to_string())
        },
    })
}

/// Validates a Yarn version string using strict ASCII byte checks (no regexes):
/// must be non-empty, start with an ASCII alphanumeric character, contain only
/// ASCII alphanumerics or `.`, `_`, `-`, and contain no `..` sequence.
pub fn is_valid_yarn_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    let mut prev_dot = false;
    for &b in rest {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            prev_dot = false;
        } else {
            return false;
        }
    }
    true
}

/// Extracts `<version>` from a standard `.yarn/releases/yarn-<version>.cjs` path.
pub fn parse_pinned_yarn_version(yarn_path: &str) -> Option<&str> {
    let rest = yarn_path.strip_prefix(".yarn/releases/yarn-")?;
    let ver = rest.strip_suffix(".cjs")?;
    if is_valid_yarn_version(ver) {
        Some(ver)
    } else {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod native {
    use std::io;
    use std::path::{Component, Path, PathBuf};
    use std::time::Duration;

    use cordis_config_core::{dump_yaml, parse_yaml, ConfigValue};
    use flate2::read::GzDecoder;
    use tar::Archive;

    use crate::http::{self, HttpError};
    use crate::scaffold::BoundedReader;
    use crate::yarn::{is_valid_yarn_version, parse_pinned_yarn_version, StageYarnAgent};

    /// Maximum decompressed bytes allowed when reading a `@yarnpkg/cli-dist` tarball stream (64 MiB).
    pub const MAX_YARN_ARCHIVE_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
    /// Maximum decompressed bytes allowed for `package/bin/yarn.js` (32 MiB).
    pub const MAX_YARN_JS_BYTES: u64 = 32 * 1024 * 1024;

    /// Options for [`stage_yarn_bin`].
    #[derive(Debug, Clone)]
    pub struct StageYarnOptions {
        pub root_dir: PathBuf,
        pub registry: String,
        pub agent: Option<StageYarnAgent>,
        pub cache_dir: PathBuf,
        pub temp_dir: PathBuf,
        pub timeout: Option<Duration>,
    }

    /// Error returned by [`stage_yarn_bin`].
    #[derive(Debug, Clone)]
    pub enum StageYarnError {
        TimedOut,
        Message(String),
    }

    impl std::fmt::Display for StageYarnError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::TimedOut => f.write_str("timed out"),
                Self::Message(msg) => f.write_str(msg),
            }
        }
    }

    impl std::error::Error for StageYarnError {}

    impl From<HttpError> for StageYarnError {
        fn from(err: HttpError) -> Self {
            match err {
                HttpError::HeaderTimeout(_) | HttpError::BodyTimeout(_) => Self::TimedOut,
                HttpError::Status {
                    status,
                    reason,
                    url,
                } => Self::Message(format!(
                    "request failed with status code {status} {reason} from {url}"
                )),
                other => Self::Message(other.to_string()),
            }
        }
    }

    /// Computes default cache and temp directories for Yarn binary staging.
    pub fn default_yarn_dirs() -> (PathBuf, PathBuf) {
        let cache_base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|h| h.join(".cache"))
            })
            .unwrap_or_else(std::env::temp_dir);
        let cache_dir = cache_base.join("create-cordis").join(".yarn/releases");
        let temp_dir = std::env::temp_dir()
            .join("create-cordis")
            .join("@yarnpkg/cli-dist");
        (cache_dir, temp_dir)
    }

    /// Implements the 5 Yarn binary staging rules from `packages/create/src/index.ts:L79-L186`.
    pub async fn stage_yarn_bin(options: &StageYarnOptions) -> Result<(), StageYarnError> {
        let pkg_path = options.root_dir.join("package.json");
        let pkg_content = match std::fs::read_to_string(&pkg_path) {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        let pkg: serde_json::Value = match serde_json::from_str(&pkg_content) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };

        // Rule 1: `package.json` has `packageManager` -> no-op.
        if pkg
            .get("packageManager")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
        {
            return Ok(());
        }

        // Rule 2: Caller isn't yarn -> no-op.
        let Some(agent) = &options.agent else {
            return Ok(());
        };
        if agent.name != "yarn" {
            return Ok(());
        }

        let rc_path = options.root_dir.join(".yarnrc.yml");
        let mut rc_obj: ConfigValue = match std::fs::read_to_string(&rc_path) {
            Ok(text) => {
                let doc = parse_yaml(&text);
                if !doc.errors.is_empty() {
                    return Ok(());
                }
                match doc.value {
                    ConfigValue::Null => ConfigValue::Object(Vec::new()),
                    obj @ ConfigValue::Object(_) => obj,
                    _ => return Ok(()),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                ConfigValue::Object(Vec::new())
            }
            Err(_) => return Ok(()),
        };

        let existing_yarn_path = match rc_obj.get("yarnPath") {
            Some(val) => match val.as_str() {
                Some(s) => Some(s.to_string()),
                None => return Ok(()),
            },
            None => None,
        };

        let target_dir = options.root_dir.join(".yarn/releases");
        let version: String;
        let mut write_rc = false;

        if let Some(ref yp) = existing_yarn_path {
            // Rule 3: Pinned recognizable yarnPath.
            let Some(pinned) = parse_pinned_yarn_version(yp) else {
                // Rule 5: Non-standard yarnPath -> no-op.
                return Ok(());
            };
            let target_file = contained_child_path(&target_dir, &format!("yarn-{pinned}.cjs"))?;
            if target_file.exists() {
                return Ok(());
            }
            version = pinned.to_string();
        } else {
            // Rule 4 vs Rule 5: Only yarn 1.x without yarnPath triggers auto-latest.
            let is_yarn_1 = agent
                .version
                .as_deref()
                .is_some_and(|v| v.starts_with("1."));
            if !is_yarn_1 {
                return Ok(());
            }
            let url = format!("{}/@yarnpkg/cli-dist", options.registry);
            let bytes = http::get_bytes(&url, options.timeout).await?;
            let meta: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| StageYarnError::Message(e.to_string()))?;
            let latest = meta
                .get("dist-tags")
                .and_then(|dt| dt.get("latest"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StageYarnError::Message("no latest version from @yarnpkg/cli-dist".to_string())
                })?;
            if !is_valid_yarn_version(latest) {
                return Err(StageYarnError::Message(format!(
                    "invalid yarn version from @yarnpkg/cli-dist: {latest}"
                )));
            }
            version = latest.to_string();
            rc_obj.set_field(
                "yarnPath",
                ConfigValue::String(format!(".yarn/releases/yarn-{version}.cjs")),
            );
            write_rc = true;
        }

        // Shared cache check with strict directory containment.
        let file_name = format!("yarn-{version}.cjs");
        let cache_file = contained_child_path(&options.cache_dir, &file_name)?;
        let target_file = contained_child_path(&target_dir, &file_name)?;
        if !cache_file.exists() {
            std::fs::create_dir_all(&options.temp_dir)
                .map_err(|e| StageYarnError::Message(e.to_string()))?;
            std::fs::create_dir_all(&options.cache_dir)
                .map_err(|e| StageYarnError::Message(e.to_string()))?;

            let url = format!(
                "{}/@yarnpkg/cli-dist/-/cli-dist-{version}.tgz",
                options.registry
            );
            let tgz_bytes = http::get_bytes(&url, options.timeout).await?;
            if let Err(err) = extract_yarn_js(&tgz_bytes, &options.temp_dir) {
                let _ = std::fs::remove_dir_all(&options.temp_dir);
                return Err(StageYarnError::Message(err));
            }

            let extracted = contained_child_path(&options.temp_dir, "yarn.js")?;
            std::fs::copy(&extracted, &cache_file)
                .map_err(|e| StageYarnError::Message(e.to_string()))?;
            let _ = std::fs::remove_dir_all(&options.temp_dir);
        }

        std::fs::create_dir_all(&target_dir).map_err(|e| StageYarnError::Message(e.to_string()))?;
        std::fs::copy(&cache_file, &target_file)
            .map_err(|e| StageYarnError::Message(e.to_string()))?;

        if write_rc {
            let dumped = dump_yaml(&rc_obj);
            std::fs::write(&rc_path, dumped).map_err(|e| StageYarnError::Message(e.to_string()))?;
        }

        Ok(())
    }

    fn contained_child_path(parent_dir: &Path, file_name: &str) -> Result<PathBuf, StageYarnError> {
        if file_name.is_empty() || file_name.contains('/') || file_name.contains('\\') {
            return Err(StageYarnError::Message(format!(
                "unsafe yarn path: {file_name}"
            )));
        }
        let mut comps = Path::new(file_name).components();
        let Some(Component::Normal(part)) = comps.next() else {
            return Err(StageYarnError::Message(format!(
                "unsafe yarn path: {file_name}"
            )));
        };
        if comps.next().is_some() {
            return Err(StageYarnError::Message(format!(
                "unsafe yarn path: {file_name}"
            )));
        }
        let joined = parent_dir.join(part);
        if joined.parent() != Some(parent_dir) || joined.file_name() != Some(part) {
            return Err(StageYarnError::Message(format!(
                "unsafe yarn path: {file_name}"
            )));
        }
        Ok(joined)
    }

    pub(crate) fn extract_yarn_js(tgz_bytes: &[u8], temp_dir: &Path) -> Result<(), String> {
        extract_yarn_js_with_limits(
            tgz_bytes,
            temp_dir,
            MAX_YARN_ARCHIVE_DECOMPRESSED_BYTES,
            MAX_YARN_JS_BYTES,
        )
    }

    pub(crate) fn extract_yarn_js_with_limits(
        tgz_bytes: &[u8],
        temp_dir: &Path,
        max_archive_bytes: u64,
        max_file_bytes: u64,
    ) -> Result<(), String> {
        let decoder = BoundedReader::new(GzDecoder::new(tgz_bytes), max_archive_bytes);
        let mut archive = Archive::new(decoder);
        let entries = archive.entries().map_err(|e| e.to_string())?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            let path = entry.path().map_err(|e| e.to_string())?;
            if path.as_ref() == Path::new("package/bin/yarn.js") {
                let entry_size = entry.header().size().map_err(|e| e.to_string())?;
                if entry_size > max_file_bytes {
                    return Err(format!(
                        "yarn.js size ({entry_size} bytes) exceeds maximum allowed size of {max_file_bytes} bytes"
                    ));
                }
                let target = temp_dir.join("yarn.js");
                let mut file = std::fs::File::create(&target).map_err(|e| e.to_string())?;
                let mut bounded_entry = BoundedReader::new(&mut entry, max_file_bytes);
                if let Err(err) = io::copy(&mut bounded_entry, &mut file) {
                    drop(file);
                    let _ = std::fs::remove_file(&target);
                    return Err(err.to_string());
                }
                return Ok(());
            }
        }
        // Verify trailing gzip stream does not exceed the decompression cap or fail CRC.
        let mut remaining = archive.into_inner();
        io::copy(&mut remaining, &mut io::sink()).map_err(|e| e.to_string())?;
        Err("package/bin/yarn.js not found in cli-dist archive".to_string())
    }

    #[cfg(test)]
    mod tests {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use flate2::write::GzEncoder;
        use flate2::Compression;

        use super::*;

        fn temp_test_dir(tag: &str) -> PathBuf {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir()
                .join(format!("cordis-yarn-unit-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        fn build_zero_tgz(entry_path: &str, size: u64) -> Vec<u8> {
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            header.set_mode(0o644);
            header.set_cksum();
            let zeros = std::io::repeat(0u8).take(size);
            builder.append_data(&mut header, entry_path, zeros).unwrap();
            let encoder = builder.into_inner().unwrap();
            encoder.finish().unwrap()
        }

        #[test]
        fn validates_yarn_versions_and_pinned_paths() {
            for valid in [
                "4.1.1",
                "4.0.0-rc.1",
                "4.1.0-git.20240101",
                "4.14.1",
                "4_0_0",
                "0",
            ] {
                assert!(
                    is_valid_yarn_version(valid),
                    "expected valid version: {valid}"
                );
                let pinned = format!(".yarn/releases/yarn-{valid}.cjs");
                assert_eq!(parse_pinned_yarn_version(&pinned), Some(valid));
            }

            for invalid in [
                "",
                ".",
                "..",
                "../evil",
                "..\\evil",
                "/../../../../escaped-yarn-canary",
                "4.0.0/../../x",
                "4.0.0\\..\\evil",
                ".4.0.0",
                "-4.0.0",
                "_4.0.0",
                "1.0..2",
                "4.0.0?query=1",
                "4.0.0#frag",
                "4.0.0%2f..",
                "4.0.0 evil",
            ] {
                assert!(
                    !is_valid_yarn_version(invalid),
                    "expected invalid version: {invalid}"
                );
                let pinned = format!(".yarn/releases/yarn-{invalid}.cjs");
                assert_eq!(parse_pinned_yarn_version(&pinned), None);
            }
        }

        #[test]
        fn contained_child_path_rejects_escapes() {
            let base = Path::new("/tmp/yarn-base");
            assert_eq!(
                contained_child_path(base, "yarn-4.1.1.cjs").unwrap(),
                base.join("yarn-4.1.1.cjs")
            );
            for bad in [
                "",
                ".",
                "..",
                "../evil.cjs",
                "..\\evil.cjs",
                "sub/file.cjs",
                "/abs/file.cjs",
            ] {
                assert!(
                    contained_child_path(base, bad).is_err(),
                    "expected rejection for {bad}"
                );
            }
        }

        #[test]
        fn extract_yarn_js_enforces_exact_file_limit_and_cleans_up() {
            let dir = temp_test_dir("exact");
            let exact = build_zero_tgz("package/bin/yarn.js", 1024);
            extract_yarn_js_with_limits(&exact, &dir, 64 * 1024, 1024).unwrap();
            assert_eq!(std::fs::metadata(dir.join("yarn.js")).unwrap().len(), 1024);

            let dir2 = temp_test_dir("over-file");
            let over = build_zero_tgz("package/bin/yarn.js", 1025);
            let err = extract_yarn_js_with_limits(&over, &dir2, 64 * 1024, 1024).unwrap_err();
            assert!(err.contains("exceeds"), "err: {err}");
            assert!(!dir2.join("yarn.js").exists());

            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&dir2);
        }

        #[test]
        fn extract_yarn_js_rejects_oversized_gzip_bomb() {
            let dir = temp_test_dir("bomb");
            // 70 MiB of zeros compresses to ~70 KiB but exceeds the 64 MiB archive & 32 MiB file caps.
            let bomb = build_zero_tgz("package/bin/yarn.js", 70 * 1024 * 1024);
            assert!(
                bomb.len() < 1024 * 1024,
                "bomb should compress small: {} bytes",
                bomb.len()
            );
            let err = extract_yarn_js(&bomb, &dir).unwrap_err();
            assert!(err.contains("exceeds"), "err: {err}");
            assert!(!dir.join("yarn.js").exists());

            // Also test bomb in a skipped entry before yarn.js exceeding the 64 MiB stream cap.
            let encoder = GzEncoder::new(Vec::new(), Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            let pad_size = 66 * 1024 * 1024u64;
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(pad_size);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder
                .append_data(
                    &mut h1,
                    "package/padding.bin",
                    std::io::repeat(0u8).take(pad_size),
                )
                .unwrap();
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(2);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "package/bin/yarn.js", &b"ok"[..])
                .unwrap();
            let mut enc = builder.into_inner().unwrap();
            enc.flush().unwrap();
            let stream_bomb = enc.finish().unwrap();

            let err2 = extract_yarn_js(&stream_bomb, &dir).unwrap_err();
            assert!(err2.contains("exceeds"), "err2: {err2}");
            assert!(!dir.join("yarn.js").exists());

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
