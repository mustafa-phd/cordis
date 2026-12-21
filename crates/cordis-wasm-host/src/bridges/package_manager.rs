use super::routing::{MethodFn, build_routed_service};
use crate::abi::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER, decode_postcard,
    encode_postcard,
};
use crate::host::WasmRpcService;
use std::collections::HashMap;
use std::sync::Arc;

fn validate_normal_relative_path(raw: &str, label: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{label} must be non-empty"));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(format!("{label} must not contain NUL bytes"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("{label} must be a relative path"));
    }
    let mut has_normal = false;
    for component in std::path::Path::new(raw).components() {
        match component {
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::ParentDir => {
                return Err(format!("{label} must not contain parent traversal"));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(format!("{label} must be a relative path"));
            }
            std::path::Component::CurDir => {
                return Err(format!("{label} must contain only normal path components"));
            }
        }
    }
    if !has_normal {
        return Err(format!("{label} must be non-empty"));
    }
    Ok(())
}

fn package_state_to_info(pkg: &cordis_package_manager::state::PackageState) -> PackageInfo {
    PackageInfo {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        resolution: pkg.resolution.clone(),
        local: pkg.local,
        realpath: pkg.realpath.clone(),
    }
}

/// Creates a read-only `package_manager` [`WasmRpcService`] bridge backed directly by
/// [`cordis_package_manager::PackageManager`] and its cached O(1) [`cordis_package_manager::PackageIndex`].
///
/// Supported methods:
/// - `"get"`: [`GetPackageRequest`] -> [`GetPackageResponse`]
/// - `"list"`: `()` -> [`ListPackagesResponse`]
/// - `"resolve"`: [`ResolvePackageRequest`] -> [`ResolvePackageResponse`]
/// - `"agent"`: `()` -> [`AgentInfoResponse`]
pub fn package_manager_rpc_service(
    pm: Arc<cordis_package_manager::PackageManager>,
) -> WasmRpcService {
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(4);

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "get",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: GetPackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    let package = index.get_by_name(&req.name).map(package_state_to_info);
                    encode_postcard(&GetPackageResponse { package }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "list",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    let packages: Vec<PackageInfo> =
                        index.packages().iter().map(package_state_to_info).collect();
                    encode_postcard(&ListPackagesResponse { packages })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "resolve",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: ResolvePackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    validate_normal_relative_path(&req.specifier, "package specifier")?;
                    let index = pm.package_index().await.map_err(|err| err.to_string())?;
                    if let Some(pkg) = index.get_by_name(&req.specifier) {
                        return encode_postcard(&ResolvePackageResponse {
                            resolved_path: Some(pkg.realpath.clone()),
                        })
                        .map_err(|err| err.to_string());
                    }

                    let root = pm.root();
                    let base = match req.from_dir {
                        Some(ref rel) if !rel.is_empty() => {
                            validate_normal_relative_path(rel, "from_dir")?;
                            root.join(rel)
                        }
                        _ => root.to_path_buf(),
                    };
                    let canonical_root = tokio::fs::canonicalize(root)
                        .await
                        .unwrap_or_else(|_| root.to_path_buf());
                    let candidate = base.join("node_modules").join(&req.specifier);
                    let resolved_path = if tokio::fs::try_exists(&candidate).await.unwrap_or(false)
                    {
                        match tokio::fs::canonicalize(&candidate).await {
                            Ok(canonical) if canonical.starts_with(&canonical_root) => {
                                Some(canonical.to_string_lossy().into_owned())
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    encode_postcard(&ResolvePackageResponse { resolved_path })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "agent",
        Arc::new(move |payload| {
            let pm = Arc::clone(&pm);
            Box::pin(async move {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let info = pm.agent().await.map_err(|err| err.to_string())?;
                let resp = AgentInfoResponse {
                    name: info.name.as_str().to_owned(),
                    version: if info.version.is_empty() {
                        None
                    } else {
                        Some(info.version)
                    },
                };
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );

    build_routed_service(SERVICE_PACKAGE_MANAGER, routes)
}
