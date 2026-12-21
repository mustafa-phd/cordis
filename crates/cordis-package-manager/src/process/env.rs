use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::types::Env;

fn get_path_key(env: &Env) -> String {
    if cfg!(windows) {
        env.keys()
            .find(|k| k.eq_ignore_ascii_case("PATH"))
            .cloned()
            .unwrap_or_else(|| "Path".to_string())
    } else {
        "PATH".to_string()
    }
}

/// Matches inherited `npm_*` lifecycle/package/exec metadata and any `npm_config_*`
/// (case-insensitive) in O(1) without regex.
fn is_sanitized_npm_env(key: &str) -> bool {
    const NPM_CONFIG_PREFIX: &[u8] = b"npm_config_";
    if key
        .as_bytes()
        .get(..NPM_CONFIG_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(NPM_CONFIG_PREFIX))
    {
        return true;
    }
    let Some(rest) = key.strip_prefix("npm_") else {
        return false;
    };
    rest.starts_with("package_")
        || rest.starts_with("lifecycle_")
        || matches!(rest, "execpath" | "node_execpath" | "command")
}

/// Matches Yarn Berry's temporary `xfs-<hex>` wrapper bin directory without regex.
fn is_berry_bin(dir: &Path) -> bool {
    let Some(base) = dir.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    let Some(hex) = base.strip_prefix("xfs-") else {
        return false;
    };
    if hex.is_empty()
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    ["yarn", "node"]
        .iter()
        .all(|name| dir.join(name).exists() || dir.join(format!("{name}.cmd")).exists())
}

/// Build a sanitized environment for invoking a package manager subprocess.
pub fn create_env(base: Option<&Env>) -> Env {
    let mut env: Env = match base {
        Some(map) => map.clone(),
        None => std::env::vars().collect(),
    };

    env.retain(|key, _| !is_sanitized_npm_env(key));

    let berry_bin = env.remove("BERRY_BIN_FOLDER");
    env.remove("PROJECT_CWD");
    env.remove("INIT_CWD");

    let path_key = get_path_key(&env);
    if let Some(path_val) = env.get(&path_key).cloned() {
        let filtered: Vec<PathBuf> = std::env::split_paths(&path_val)
            .filter(|dir| {
                if let Some(ref berry) = berry_bin
                    && dir.as_os_str() == OsStr::new(berry)
                {
                    return false;
                }
                !is_berry_bin(dir)
            })
            .collect();
        if let Ok(joined) = std::env::join_paths(filtered) {
            env.insert(path_key, joined.to_string_lossy().into_owned());
        }
    }

    // Corepack would otherwise wait for a confirmation to download the declared version.
    env.insert(
        "COREPACK_ENABLE_DOWNLOAD_PROMPT".to_string(),
        "0".to_string(),
    );
    env
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

type WhichCacheKey = (String, String, String);

fn which_cache() -> &'static Mutex<HashMap<WhichCacheKey, Option<PathBuf>>> {
    static CACHE: OnceLock<Mutex<HashMap<WhichCacheKey, Option<PathBuf>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Clear all cached `which` lookup results.
pub fn invalidate_which_cache() {
    if let Ok(mut guard) = which_cache().lock() {
        guard.clear();
    }
}

/// Locate an executable on `PATH` from `env`, caching results by `(command, PATH, PATHEXT)`.
pub fn which(command: &str, env: &Env) -> Option<PathBuf> {
    let path_key = get_path_key(env);
    let path_val = env.get(&path_key).cloned().unwrap_or_default();
    let pathext = if cfg!(windows) {
        env.get("PATHEXT")
            .cloned()
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string())
    } else {
        String::new()
    };

    let cache_key = (command.to_string(), path_val.clone(), pathext.clone());
    if let Ok(guard) = which_cache().lock()
        && let Some(cached) = guard.get(&cache_key)
    {
        return cached.clone();
    }

    let exts: Vec<&str> = if cfg!(windows) {
        pathext.split(';').filter(|s| !s.is_empty()).collect()
    } else {
        vec![""]
    };

    let mut found = None;
    'outer: for dir in std::env::split_paths(&path_val) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = dir.join(format!("{command}{ext}"));
            if is_executable_file(&candidate) {
                found = Some(candidate);
                break 'outer;
            }
        }
    }

    if let Ok(mut guard) = which_cache().lock() {
        guard.insert(cache_key, found.clone());
    }
    found
}
