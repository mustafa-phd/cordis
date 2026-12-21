//! Yarn Berry hoisted (`node_modules/.yarn-state.yml`) and isolated (`.yarn/install-state.gz`)
//! install-state readers.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{Mutex, OnceCell};

use crate::files::{
    is_missing, normalize_lexical, read_text, realpath, resolve_path, run_bounded, run_bounded_map,
    Locator, ManifestReader, CONCURRENCY_LIMIT,
};
use crate::readers::ReaderError;
use crate::state::{insert_isolated_target, split_name, InstallState, PackageState, Target};
use crate::v8_decode::{decode_gzip_v8, V8Document};
use crate::yaml::{parse_yaml, YamlValue};

/// Supported Yarn Berry version range `[min, max)` for the pnpm linker.
pub const YARN_PNPM_LINKER_VERSIONS: (&str, &str) = ("3.2.0", "5.0.0");

const PNPM_LINKER_KEY: &str = r#"{"name":"PnpmLinker","version":3}"#;
const PNPM_INSTALLER_KEY: &str = r#"{"name":"PnpmInstaller","version":2}"#;

/// Strip `virtual:<hash>#` prefix from a Yarn virtual reference without regex.
fn devirtualize(reference: &str) -> &str {
    if let Some(rest) = reference.strip_prefix("virtual:") {
        if let Some(hash_idx) = rest.find('#') {
            return &rest[hash_idx + 1..];
        }
    }
    reference
}

fn is_local_reference(reference: &str) -> bool {
    reference.starts_with("workspace:")
        || reference.starts_with("file:")
        || reference.starts_with("link:")
        || reference.starts_with("portal:")
}

/// Convert a Yarn portable path (e.g. `/C:/foo` or `/unc/server/share`) to a native path.
fn from_portable_path(path: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let bytes = path.as_bytes();
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            return PathBuf::from(path[1..].replace('/', "\\"));
        }
        if let Some(rest) = path.strip_prefix("/unc/") {
            return PathBuf::from(format!("\\\\{}", rest.replace('/', "\\")));
        }
        PathBuf::from(path.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(path)
    }
}

/// Read the install state of Yarn Berry's `node-modules` linker from `node_modules/.yarn-state.yml`.
pub async fn read_yarn_berry_hoisted_state(root: &Path) -> Result<InstallState, ReaderError> {
    let mut state = InstallState::new();
    let Some(text) = read_text(&resolve_path(root, "node_modules/.yarn-state.yml")).await? else {
        return Ok(state);
    };
    let doc = parse_yaml(&text)?;
    let Some(entries) = doc.as_map() else {
        return Ok(state);
    };

    struct YarnHoistedItem {
        location: String,
        locator: String,
        ident: String,
        version: Option<String>,
        local: bool,
    }

    let locate = Locator::new(root).await;
    let manifests = ManifestReader::new();
    let mut items = Vec::new();

    for (locator, entry) in entries {
        if locator == "__metadata" {
            continue;
        }
        let (ident, raw) = split_name(locator);
        let reference = devirtualize(&raw);
        let local = is_local_reference(reference);
        let version = reference
            .strip_prefix("npm:")
            .map(|rest| rest.split("::").next().unwrap_or(rest).to_string());

        let Some(locs) = entry.get("locations").and_then(YamlValue::as_seq) else {
            continue;
        };
        for loc_val in locs {
            let Some(location) = loc_val.as_str() else {
                continue;
            };
            if location.is_empty() {
                continue;
            }
            items.push(YarnHoistedItem {
                location: location.to_string(),
                locator: locator.clone(),
                ident: ident.clone(),
                version: version.clone(),
                local,
            });
        }
    }

    for (location, pkg) in run_bounded_map(CONCURRENCY_LIMIT, items, |item| {
        let locate = &locate;
        let manifests = &manifests;
        async move {
            let name = if item.local {
                let abs_loc = resolve_path(root, &item.location);
                manifests.read_name(&abs_loc).await.unwrap_or(item.ident)
            } else {
                item.ident
            };
            let realpath = locate.locate(&item.location, item.local).await;
            (
                item.location,
                PackageState {
                    name,
                    version: item.version,
                    resolution: item.locator,
                    local: item.local,
                    realpath,
                },
            )
        }
    })
    .await
    {
        state.insert(location, pkg);
    }

    Ok(state)
}

#[derive(Debug, Clone)]
struct YarnDescriptor {
    ident_hash: String,
    scope: Option<String>,
    name: String,
    descriptor_hash: String,
}

impl YarnDescriptor {
    fn stringify_ident(&self) -> String {
        match &self.scope {
            Some(scope) => format!("@{scope}/{}", self.name),
            None => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct YarnPackage {
    ident_hash: String,
    scope: Option<String>,
    name: String,
    locator_hash: String,
    reference: String,
    version: Option<String>,
    soft: bool,
    dependencies: Vec<YarnDescriptor>,
}

impl YarnPackage {
    fn stringify_ident(&self) -> String {
        match &self.scope {
            Some(scope) => format!("@{scope}/{}", self.name),
            None => self.name.clone(),
        }
    }

    fn is_workspace(&self) -> bool {
        devirtualize(&self.reference).starts_with("workspace:")
    }
}

#[derive(Debug, Clone)]
struct YarnPackagePaths {
    package_location: String,
    dependencies_location: Option<String>,
}

fn extract_pnpm_linker_data(
    doc: &V8Document,
    install_state_path: &Path,
) -> Result<(HashMap<String, YarnPackagePaths>, bool), ReaderError> {
    let linkers = doc.get_field(&doc.root, "linkersCustomData");
    if let Some(linkers_val) = linkers {
        if let Some(linker) = doc.get_map_str(linkers_val, PNPM_LINKER_KEY) {
            let mut paths = HashMap::new();
            if let Some(by_loc) = doc
                .get_field(linker, "pathsByLocator")
                .and_then(|v| doc.as_map(v))
            {
                for (k, v) in by_loc {
                    let Some(locator_hash) = doc.as_str(k) else {
                        continue;
                    };
                    let Some(pkg_loc) = doc
                        .get_field(v, "packageLocation")
                        .and_then(|x| doc.as_str(x))
                    else {
                        continue;
                    };
                    let deps_loc = doc
                        .get_field(v, "dependenciesLocation")
                        .and_then(|x| doc.as_str(x))
                        .map(str::to_string);
                    paths.insert(
                        locator_hash.to_string(),
                        YarnPackagePaths {
                            package_location: pkg_loc.to_string(),
                            dependencies_location: deps_loc,
                        },
                    );
                }
            }
            return Ok((paths, true));
        }
    }

    let installers = doc.get_field(&doc.root, "installersCustomData");
    if let Some(installers_val) = installers {
        if let Some(installer) = doc.get_map_str(installers_val, PNPM_INSTALLER_KEY) {
            let mut paths = HashMap::new();
            if let Some(by_loc) = doc
                .get_field(installer, "pathByLocator")
                .and_then(|v| doc.as_map(v))
            {
                for (k, v) in by_loc {
                    let (Some(locator_hash), Some(location)) = (doc.as_str(k), doc.as_str(v))
                    else {
                        continue;
                    };
                    paths.insert(
                        locator_hash.to_string(),
                        YarnPackagePaths {
                            package_location: location.to_string(),
                            dependencies_location: Some(format!("{location}/node_modules")),
                        },
                    );
                }
            }
            return Ok((paths, false));
        }
    }

    let mut keys = Vec::new();
    if let Some(entries) = linkers.and_then(|v| doc.as_map(v)) {
        for (k, _) in entries {
            if let Some(s) = doc.as_str(k) {
                keys.push(s.to_string());
            }
        }
    }
    if let Some(entries) = installers.and_then(|v| doc.as_map(v)) {
        for (k, _) in entries {
            if let Some(s) = doc.as_str(k) {
                keys.push(s.to_string());
            }
        }
    }
    let found = if keys.is_empty() {
        "none".to_string()
    } else {
        keys.join(", ")
    };
    Err(ReaderError::Unsupported(format!(
        "{} has no data of a supported pnpm linker, found {found}",
        install_state_path.display()
    )))
}

fn parse_stored_packages(doc: &V8Document) -> HashMap<String, YarnPackage> {
    let mut out = HashMap::new();
    let Some(entries) = doc
        .get_field(&doc.root, "storedPackages")
        .and_then(|v| doc.as_map(v))
    else {
        return out;
    };

    for (k, v) in entries {
        let Some(locator_hash) = doc.as_str(k) else {
            continue;
        };
        let ident_hash = doc
            .get_field(v, "identHash")
            .and_then(|x| doc.as_str(x))
            .unwrap_or_default()
            .to_string();
        let scope = doc
            .get_field(v, "scope")
            .and_then(|x| doc.as_str(x))
            .map(str::to_string);
        let name = doc
            .get_field(v, "name")
            .and_then(|x| doc.as_str(x))
            .unwrap_or_default()
            .to_string();
        let reference = doc
            .get_field(v, "reference")
            .and_then(|x| doc.as_str(x))
            .unwrap_or_default()
            .to_string();
        let version = doc
            .get_field(v, "version")
            .and_then(|x| doc.as_str(x))
            .map(str::to_string);
        let soft = doc.get_field(v, "linkType").and_then(|x| doc.as_str(x)) == Some("SOFT");

        let mut dependencies = Vec::new();
        if let Some(deps) = doc.get_field(v, "dependencies").and_then(|x| doc.as_map(x)) {
            for (_, dep_v) in deps {
                let dep_ident = doc
                    .get_field(dep_v, "identHash")
                    .and_then(|x| doc.as_str(x))
                    .unwrap_or_default()
                    .to_string();
                let dep_scope = doc
                    .get_field(dep_v, "scope")
                    .and_then(|x| doc.as_str(x))
                    .map(str::to_string);
                let dep_name = doc
                    .get_field(dep_v, "name")
                    .and_then(|x| doc.as_str(x))
                    .unwrap_or_default()
                    .to_string();
                let desc_hash = doc
                    .get_field(dep_v, "descriptorHash")
                    .and_then(|x| doc.as_str(x))
                    .unwrap_or_default()
                    .to_string();
                dependencies.push(YarnDescriptor {
                    ident_hash: dep_ident,
                    scope: dep_scope,
                    name: dep_name,
                    descriptor_hash: desc_hash,
                });
            }
        }

        out.insert(
            locator_hash.to_string(),
            YarnPackage {
                ident_hash,
                scope,
                name,
                locator_hash: locator_hash.to_string(),
                reference,
                version,
                soft,
                dependencies,
            },
        );
    }
    out
}

fn parse_stored_resolutions(doc: &V8Document) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(entries) = doc
        .get_field(&doc.root, "storedResolutions")
        .and_then(|v| doc.as_map(v))
    else {
        return out;
    };
    for (k, v) in entries {
        if let (Some(desc), Some(loc)) = (doc.as_str(k), doc.as_str(v)) {
            out.insert(desc.to_string(), loc.to_string());
        }
    }
    out
}

fn parse_accessible_locators(doc: &V8Document) -> Vec<String> {
    let Some(items) = doc
        .get_field(&doc.root, "accessibleLocators")
        .and_then(|v| doc.as_set(v))
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| doc.as_str(v).map(str::to_string))
        .collect()
}

/// Read the install state of Yarn Berry's `pnpm` linker from `.yarn/install-state.gz`.
pub async fn read_yarn_berry_isolated_state(
    root: &Path,
    install_state_path: &Path,
) -> Result<InstallState, ReaderError> {
    let real_root = realpath(root)
        .await
        .unwrap_or_else(|_| normalize_lexical(root));
    let mut state = InstallState::new();

    let bytes = match tokio::fs::read(install_state_path).await {
        Ok(b) => b,
        Err(err) if is_missing(&err) => return Ok(state),
        Err(err) => return Err(ReaderError::Io(err)),
    };

    let doc = decode_gzip_v8(&bytes)?;
    let (paths, links_store_entries) = extract_pnpm_linker_data(&doc, install_state_path)?;
    let packages = parse_stored_packages(&doc);
    let resolutions = parse_stored_resolutions(&doc);
    let accessible = parse_accessible_locators(&doc);

    let mut by_reference: HashMap<String, String> = HashMap::new();
    for pkg in packages.values() {
        by_reference.insert(
            format!("{}#{}", pkg.ident_hash, pkg.reference),
            pkg.locator_hash.clone(),
        );
    }

    let manifests = ManifestReader::new();
    let target_cache: Arc<Mutex<HashMap<String, Arc<OnceCell<Target>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let get_target =
        |pkg: YarnPackage,
         pkg_location: PathBuf,
         manifests: ManifestReader,
         cache: Arc<Mutex<HashMap<String, Arc<OnceCell<Target>>>>>| async move {
            let cell = {
                let mut guard = cache.lock().await;
                guard
                    .entry(pkg.locator_hash.clone())
                    .or_insert_with(|| Arc::new(OnceCell::new()))
                    .clone()
            };
            cell.get_or_init(|| async move {
                let local = pkg.soft;
                let real_dir = if local {
                    realpath(&pkg_location).await.unwrap_or(pkg_location)
                } else {
                    pkg_location
                };
                let ident = pkg.stringify_ident();
                let name = if devirtualize(&pkg.reference).starts_with("npm:") {
                    ident
                } else {
                    manifests.read_name(&real_dir).await.unwrap_or(ident)
                };
                Target {
                    name,
                    version: pkg.version,
                    realpath: real_dir.to_string_lossy().into_owned(),
                    local,
                }
            })
            .await
            .clone()
        };

    let mut pending: Vec<(PathBuf, YarnPackage, PathBuf)> = Vec::new();
    let mut direct_hard: Vec<(YarnPackage, PathBuf)> = Vec::new();

    for locator_hash in accessible {
        let Some(pkg) = packages.get(&locator_hash) else {
            continue;
        };
        let Some(loc_info) = paths.get(&locator_hash) else {
            continue;
        };
        let Some(ref deps_loc_str) = loc_info.dependencies_location else {
            continue;
        };
        if pkg.reference.starts_with("virtual:") && pkg.is_workspace() {
            continue;
        }

        let pkg_loc = from_portable_path(&loc_info.package_location);
        let deps_loc = from_portable_path(deps_loc_str);
        let folder = if pkg.soft {
            let target = get_target(
                pkg.clone(),
                pkg_loc.clone(),
                manifests.clone(),
                Arc::clone(&target_cache),
            )
            .await;
            let rel = deps_loc
                .strip_prefix(&pkg_loc)
                .map(Path::to_path_buf)
                .unwrap_or_else(|_| PathBuf::from("node_modules"));
            PathBuf::from(&target.realpath).join(rel)
        } else {
            deps_loc
        };

        let mut links_itself = false;
        for desc in &pkg.dependencies {
            let Some(dep_hash) = resolutions.get(&desc.descriptor_hash) else {
                continue;
            };
            let Some(mut dep) = packages.get(dep_hash) else {
                continue;
            };
            if dep.reference.starts_with("virtual:") && dep.is_workspace() {
                let ref_key = format!("{}#{}", dep.ident_hash, devirtualize(&dep.reference));
                let Some(real_hash) = by_reference.get(&ref_key) else {
                    continue;
                };
                let Some(real_dep) = packages.get(real_hash) else {
                    continue;
                };
                dep = real_dep;
            }
            let Some(dep_paths) = paths.get(&dep.locator_hash) else {
                continue;
            };
            if desc.ident_hash == pkg.ident_hash {
                links_itself = true;
            }
            pending.push((
                folder.join(desc.stringify_ident()),
                dep.clone(),
                from_portable_path(&dep_paths.package_location),
            ));
        }

        if pkg.is_workspace() {
            continue;
        }
        if links_store_entries {
            if !links_itself {
                pending.push((folder.join(pkg.stringify_ident()), pkg.clone(), pkg_loc));
            }
        } else if !pkg.soft {
            direct_hard.push((pkg.clone(), pkg_loc));
        }
    }

    let pending_futs = pending.into_iter().map(|(link_loc, pkg, pkg_loc)| {
        let manifests = manifests.clone();
        let cache = Arc::clone(&target_cache);
        async move {
            let target = get_target(pkg, pkg_loc, manifests, cache).await;
            (link_loc, target)
        }
    });
    for (link_loc, target) in run_bounded(CONCURRENCY_LIMIT, pending_futs).await {
        insert_isolated_target(&mut state, &real_root, &link_loc, target);
    }

    let hard_futs = direct_hard.into_iter().map(|(pkg, pkg_loc)| {
        let manifests = manifests.clone();
        let cache = Arc::clone(&target_cache);
        async move { get_target(pkg, pkg_loc, manifests, cache).await }
    });
    for target in run_bounded(CONCURRENCY_LIMIT, hard_futs).await {
        let path = PathBuf::from(&target.realpath);
        insert_isolated_target(&mut state, &real_root, &path, target);
    }

    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn reads_yarn_berry_hoisted_state() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-berry-hoisted-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(
            dir.join("node_modules/.yarn-state.yml"),
            "__metadata:\n  version: 2\n'alpha@npm:1.2.3':\n  locations:\n    - 'node_modules/alpha'\n'root@workspace:.':\n  locations:\n    - ''\n",
        )
        .unwrap();

        let state = read_yarn_berry_hoisted_state(&dir).await.unwrap();
        assert_eq!(state.len(), 1);
        assert_eq!(state["node_modules/alpha"].name, "alpha");
        assert_eq!(
            state["node_modules/alpha"].version.as_deref(),
            Some("1.2.3")
        );
        assert!(!state["node_modules/alpha"].local);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_unsupported_v8_version_in_install_state_gz() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-berry-v8err-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join(".yarn")).unwrap();
        let state_path = dir.join(".yarn/install-state.gz");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&[0xFF, 99, b'0']).unwrap();
        std::fs::write(&state_path, gz.finish().unwrap()).unwrap();

        let err = read_yarn_berry_isolated_state(&dir, &state_path)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("unsupported V8 serialization format version 99"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reads_yarn_berry_isolated_v4_install_state_gz() {
        fn push_str(buf: &mut Vec<u8>, s: &str) {
            buf.push(b'"');
            let mut n = s.len();
            loop {
                let mut byte = (n & 0x7F) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if n == 0 {
                    break;
                }
            }
            buf.extend_from_slice(s.as_bytes());
        }

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-pm-yarn-berry-iso-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join(".yarn")).unwrap();
        let real_dir = std::fs::canonicalize(&dir).unwrap();
        let root_str = real_dir.to_string_lossy().replace('\\', "/");
        let root_deps = format!("{root_str}/node_modules");
        let store_pkg = format!("{root_str}/node_modules/.store/alpha-1.0.0/package");
        let store_deps = format!("{root_str}/node_modules/.store/alpha-1.0.0/node_modules");

        // Build minimal V8 v15 Yarn 4 install-state payload
        let mut buf = vec![0xFF, 15, b'o']; // root object

        // linkersCustomData: Map([[PNPM_LINKER_KEY, { pathsByLocator: Map([...]) }]])
        push_str(&mut buf, "linkersCustomData");
        buf.push(b';');
        push_str(&mut buf, PNPM_LINKER_KEY);
        buf.push(b'o');
        push_str(&mut buf, "pathsByLocator");
        buf.push(b';');
        // root locator
        push_str(&mut buf, "loc-root");
        buf.push(b'o');
        push_str(&mut buf, "packageLocation");
        push_str(&mut buf, &root_str);
        push_str(&mut buf, "dependenciesLocation");
        push_str(&mut buf, &root_deps);
        buf.extend_from_slice(&[b'{', 2]);
        // alpha locator
        push_str(&mut buf, "loc-alpha");
        buf.push(b'o');
        push_str(&mut buf, "packageLocation");
        push_str(&mut buf, &store_pkg);
        push_str(&mut buf, "dependenciesLocation");
        push_str(&mut buf, &store_deps);
        buf.extend_from_slice(&[b'{', 2]);
        buf.extend_from_slice(&[b':', 4]); // end pathsByLocator map
        buf.extend_from_slice(&[b'{', 1]); // end linker obj
        buf.extend_from_slice(&[b':', 2]); // end linkersCustomData map

        // accessibleLocators: Set(["loc-root", "loc-alpha"])
        push_str(&mut buf, "accessibleLocators");
        buf.push(b'\'');
        push_str(&mut buf, "loc-root");
        push_str(&mut buf, "loc-alpha");
        buf.extend_from_slice(&[b',', 2]);

        // storedResolutions: Map([["desc-alpha", "loc-alpha"]])
        push_str(&mut buf, "storedResolutions");
        buf.push(b';');
        push_str(&mut buf, "desc-alpha");
        push_str(&mut buf, "loc-alpha");
        buf.extend_from_slice(&[b':', 2]);

        // storedPackages: Map([["loc-root", ...], ["loc-alpha", ...]])
        push_str(&mut buf, "storedPackages");
        buf.push(b';');
        // loc-root
        push_str(&mut buf, "loc-root");
        buf.push(b'o');
        push_str(&mut buf, "identHash");
        push_str(&mut buf, "id-root");
        push_str(&mut buf, "scope");
        buf.push(b'0');
        push_str(&mut buf, "name");
        push_str(&mut buf, "root");
        push_str(&mut buf, "locatorHash");
        push_str(&mut buf, "loc-root");
        push_str(&mut buf, "reference");
        push_str(&mut buf, "workspace:.");
        push_str(&mut buf, "version");
        push_str(&mut buf, "0.0.0");
        push_str(&mut buf, "linkType");
        push_str(&mut buf, "SOFT");
        push_str(&mut buf, "dependencies");
        buf.push(b';');
        push_str(&mut buf, "id-alpha");
        buf.push(b'o');
        push_str(&mut buf, "identHash");
        push_str(&mut buf, "id-alpha");
        push_str(&mut buf, "scope");
        buf.push(b'0');
        push_str(&mut buf, "name");
        push_str(&mut buf, "alpha");
        push_str(&mut buf, "descriptorHash");
        push_str(&mut buf, "desc-alpha");
        buf.extend_from_slice(&[b'{', 4]);
        buf.extend_from_slice(&[b':', 2]);
        buf.extend_from_slice(&[b'{', 8]);

        // loc-alpha
        push_str(&mut buf, "loc-alpha");
        buf.push(b'o');
        push_str(&mut buf, "identHash");
        push_str(&mut buf, "id-alpha");
        push_str(&mut buf, "scope");
        buf.push(b'0');
        push_str(&mut buf, "name");
        push_str(&mut buf, "alpha");
        push_str(&mut buf, "locatorHash");
        push_str(&mut buf, "loc-alpha");
        push_str(&mut buf, "reference");
        push_str(&mut buf, "npm:1.0.0");
        push_str(&mut buf, "version");
        push_str(&mut buf, "1.0.0");
        push_str(&mut buf, "linkType");
        push_str(&mut buf, "HARD");
        push_str(&mut buf, "dependencies");
        buf.extend_from_slice(&[b';', b':', 0]);
        buf.extend_from_slice(&[b'{', 8]);

        buf.extend_from_slice(&[b':', 4]); // end storedPackages map
        buf.extend_from_slice(&[b'{', 4]); // end root obj

        let state_path = dir.join(".yarn/install-state.gz");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&buf).unwrap();
        std::fs::write(&state_path, gz.finish().unwrap()).unwrap();

        let state = read_yarn_berry_isolated_state(&dir, &state_path)
            .await
            .unwrap();
        assert_eq!(state["node_modules/alpha"].name, "alpha");
        assert_eq!(
            state["node_modules/alpha"].version.as_deref(),
            Some("1.0.0")
        );
        assert!(!state["node_modules/alpha"].local);
        assert!(state.contains_key("node_modules/.store/alpha-1.0.0/node_modules/alpha"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
