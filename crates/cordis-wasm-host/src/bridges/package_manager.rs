use super::routing::{MethodFn, build_routed_service};
use crate::abi::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER, decode_postcard,
    encode_postcard,
};
use crate::host::WasmRpcService;
use std::collections::HashMap;
use std::sync::Arc;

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
                    if req.specifier.trim().is_empty() {
                        return Err("package specifier must be non-empty".to_owned());
                    }
                    if req.specifier.contains("..") {
                        return Err(
                            "package specifier must not contain parent traversal".to_owned()
                        );
                    }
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
                            if rel.contains("..") || std::path::Path::new(rel).is_absolute() {
                                return Err(
                                    "from_dir must be a relative path inside the workspace root"
                                        .to_owned(),
                                );
                            }
                            root.join(rel)
                        }
                        _ => root.to_path_buf(),
                    };
                    let candidate = base.join("node_modules").join(&req.specifier);
                    let resolved_path = if tokio::fs::try_exists(&candidate).await.unwrap_or(false)
                    {
                        match tokio::fs::canonicalize(&candidate).await {
                            Ok(canonical) if canonical.starts_with(root) => {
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
