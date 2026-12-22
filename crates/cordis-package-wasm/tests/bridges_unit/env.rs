use cordis_package_wasm::abi::{
    EnvGetRequest, EnvGetResponse, EnvListResponse, decode_postcard, encode_postcard,
};
use cordis_package_wasm::bridges::*;
use cordis_package_wasm::host::WasmRpcCallerContext;
use cordis_package_wasm::limits::WasmResourceLimits;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[tokio::test]
async fn env_rpc_service_intersects_host_and_manifest_allowlists() {
    let mut values = HashMap::new();
    values.insert("PUBLIC_A".to_owned(), "va".to_owned());
    values.insert("PUBLIC_B".to_owned(), "vb".to_owned());
    values.insert("SECRET_C".to_owned(), "vc".to_owned());

    // Host allows PUBLIC_A and PUBLIC_B, NOT SECRET_C.
    let svc = env_rpc_service_from_map(["PUBLIC_A", "PUBLIC_B"], values);

    // Plugin manifest allows PUBLIC_A and SECRET_C -> intersection is {PUBLIC_A}.
    let mut plugin_env = HashSet::new();
    plugin_env.insert("PUBLIC_A".to_owned());
    plugin_env.insert("SECRET_C".to_owned());
    let caller = WasmRpcCallerContext::for_plugin(
        1,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("env-plugin")
    .with_allowed_env(Arc::new(plugin_env));

    // PUBLIC_A allowed
    let res = svc
        .call_with_context(
            &caller,
            "get",
            encode_postcard(&EnvGetRequest {
                key: "PUBLIC_A".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        decode_postcard::<EnvGetResponse>(&res).unwrap().value,
        Some("va".to_owned())
    );

    // PUBLIC_B denied by plugin manifest
    let err_b = svc
        .call_with_context(
            &caller,
            "get",
            encode_postcard(&EnvGetRequest {
                key: "PUBLIC_B".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        err_b.contains("env-plugin") && err_b.contains("allowed_env"),
        "{err_b}"
    );

    // SECRET_C denied by host allowlist
    let err_c = svc
        .call_with_context(
            &caller,
            "get",
            encode_postcard(&EnvGetRequest {
                key: "SECRET_C".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        err_c.contains("env-plugin") && err_c.contains("allowed_env"),
        "{err_c}"
    );

    // list returns only intersection: ["PUBLIC_A"]
    let list_res = svc
        .call_with_context(&caller, "list", encode_postcard(&()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        decode_postcard::<EnvListResponse>(&list_res).unwrap().keys,
        vec!["PUBLIC_A".to_owned()]
    );
}
