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

/// Extracts `<version>` from a standard `.yarn/releases/yarn-<version>.cjs` path.
pub fn parse_pinned_yarn_version(yarn_path: &str) -> Option<&str> {
    let rest = yarn_path.strip_prefix(".yarn/releases/yarn-")?;
    let ver = rest.strip_suffix(".cjs")?;
    if ver.is_empty() || ver.contains('/') {
        None
    } else {
        Some(ver)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod native {
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use flate2::read::GzDecoder;
    use tar::Archive;

    use crate::http::{self, HttpError};
    use crate::yarn::{parse_pinned_yarn_version, StageYarnAgent};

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
        let mut rc_map: serde_yaml::Mapping = match std::fs::read_to_string(&rc_path) {
            Ok(text) => {
                let loaded: serde_yaml::Value = match serde_yaml::from_str(&text) {
                    Ok(v) => v,
                    Err(_) => return Ok(()),
                };
                match loaded {
                    serde_yaml::Value::Null => serde_yaml::Mapping::new(),
                    serde_yaml::Value::Mapping(map) => map,
                    _ => return Ok(()),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => serde_yaml::Mapping::new(),
            Err(_) => return Ok(()),
        };

        let yarn_path_key = serde_yaml::Value::String("yarnPath".to_string());
        let existing_yarn_path = rc_map
            .get(&yarn_path_key)
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        let version: String;
        let mut write_rc = false;

        if let Some(ref yp) = existing_yarn_path {
            // Rule 3: Pinned recognizable yarnPath.
            let Some(pinned) = parse_pinned_yarn_version(yp) else {
                // Rule 5: Non-standard yarnPath -> no-op.
                return Ok(());
            };
            let target_file = options.root_dir.join(yp);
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
            version = latest.to_string();
            rc_map.insert(
                yarn_path_key,
                serde_yaml::Value::String(format!(".yarn/releases/yarn-{version}.cjs")),
            );
            write_rc = true;
        }

        // Shared cache check.
        let cache_file = options.cache_dir.join(format!("yarn-{version}.cjs"));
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
            extract_yarn_js(&tgz_bytes, &options.temp_dir).map_err(StageYarnError::Message)?;

            let extracted = options.temp_dir.join("yarn.js");
            std::fs::copy(&extracted, &cache_file)
                .map_err(|e| StageYarnError::Message(e.to_string()))?;
            let _ = std::fs::remove_dir_all(&options.temp_dir);
        }

        let target_dir = options.root_dir.join(".yarn/releases");
        std::fs::create_dir_all(&target_dir).map_err(|e| StageYarnError::Message(e.to_string()))?;
        std::fs::copy(&cache_file, target_dir.join(format!("yarn-{version}.cjs")))
            .map_err(|e| StageYarnError::Message(e.to_string()))?;

        if write_rc {
            let dumped = serde_yaml::to_string(&serde_yaml::Value::Mapping(rc_map))
                .map_err(|e| StageYarnError::Message(e.to_string()))?;
            std::fs::write(&rc_path, dumped).map_err(|e| StageYarnError::Message(e.to_string()))?;
        }

        Ok(())
    }

    fn extract_yarn_js(tgz_bytes: &[u8], temp_dir: &Path) -> Result<(), String> {
        let decoder = GzDecoder::new(tgz_bytes);
        let mut archive = Archive::new(decoder);
        let entries = archive.entries().map_err(|e| e.to_string())?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            let path = entry.path().map_err(|e| e.to_string())?;
            if path.as_ref() == Path::new("package/bin/yarn.js") {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                std::fs::write(temp_dir.join("yarn.js"), buf).map_err(|e| e.to_string())?;
                return Ok(());
            }
        }
        Err("package/bin/yarn.js not found in cli-dist archive".to_string())
    }
}
