use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::readers::ReaderError;
use crate::v8_decode::V8Document;

use super::hoisted::devirtualize;

pub(super) const PNPM_LINKER_KEY: &str = r#"{"name":"PnpmLinker","version":3}"#;
const PNPM_INSTALLER_KEY: &str = r#"{"name":"PnpmInstaller","version":2}"#;

/// Convert a Yarn portable path (e.g. `/C:/foo` or `/unc/server/share`) to a native path.
pub(super) fn from_portable_path(path: &str) -> PathBuf {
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

#[derive(Debug, Clone)]
pub(super) struct YarnDescriptor {
    pub(super) ident_hash: String,
    scope: Option<String>,
    name: String,
    pub(super) descriptor_hash: String,
}

impl YarnDescriptor {
    pub(super) fn stringify_ident(&self) -> String {
        match &self.scope {
            Some(scope) => format!("@{scope}/{}", self.name),
            None => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct YarnPackage {
    pub(super) ident_hash: String,
    scope: Option<String>,
    name: String,
    pub(super) locator_hash: String,
    pub(super) reference: String,
    pub(super) version: Option<String>,
    pub(super) soft: bool,
    pub(super) dependencies: Vec<YarnDescriptor>,
}

impl YarnPackage {
    pub(super) fn stringify_ident(&self) -> String {
        match &self.scope {
            Some(scope) => format!("@{scope}/{}", self.name),
            None => self.name.clone(),
        }
    }

    pub(super) fn is_workspace(&self) -> bool {
        devirtualize(&self.reference).starts_with("workspace:")
    }
}

#[derive(Debug, Clone)]
pub(super) struct YarnPackagePaths {
    pub(super) package_location: String,
    pub(super) dependencies_location: Option<String>,
}

pub(super) fn extract_pnpm_linker_data(
    doc: &V8Document,
    install_state_path: &Path,
) -> Result<(HashMap<String, YarnPackagePaths>, bool), ReaderError> {
    let linkers = doc.get_field(&doc.root, "linkersCustomData");
    if let Some(linkers_val) = linkers
        && let Some(linker) = doc.get_map_str(linkers_val, PNPM_LINKER_KEY)
    {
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

    let installers = doc.get_field(&doc.root, "installersCustomData");
    if let Some(installers_val) = installers
        && let Some(installer) = doc.get_map_str(installers_val, PNPM_INSTALLER_KEY)
    {
        let mut paths = HashMap::new();
        if let Some(by_loc) = doc
            .get_field(installer, "pathByLocator")
            .and_then(|v| doc.as_map(v))
        {
            for (k, v) in by_loc {
                let (Some(locator_hash), Some(location)) = (doc.as_str(k), doc.as_str(v)) else {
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

pub(super) fn parse_stored_packages(doc: &V8Document) -> HashMap<String, YarnPackage> {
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

pub(super) fn parse_stored_resolutions(doc: &V8Document) -> HashMap<String, String> {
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

pub(super) fn parse_accessible_locators(doc: &V8Document) -> Vec<String> {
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
