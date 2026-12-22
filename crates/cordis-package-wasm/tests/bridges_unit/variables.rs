use cordis_package_wasm::abi::{
    VariableGetRequest, VariableGetResponse, VariableListKeysResponse, decode_postcard,
    encode_postcard,
};
use cordis_package_wasm::bridges::*;
use cordis_package_wasm::host::WasmRpcCallerContext;
use cordis_package_wasm::limits::WasmResourceLimits;
use std::collections::HashSet;
use std::sync::Arc;

#[tokio::test]
async fn variables_rpc_service_enforces_allowlist_overrides_and_provider() {
    let vars = VariablesStore::new()
        .with_var("API_URL", "https://global.example.com")
        .with_var("SECRET_TOKEN", "s3cr3t")
        .with_plugin_var("vars-plugin", "API_URL", "https://scoped.example.com")
        .with_provider(|plugin, key| {
            if key == "DYNAMIC" {
                Some(format!("dyn:{}", plugin.unwrap_or("host")))
            } else {
                None
            }
        });
    let svc = variables_rpc_service(vars);

    let mut allowed = HashSet::new();
    allowed.insert("API_URL".to_owned());
    allowed.insert("DYNAMIC".to_owned());
    let caller = WasmRpcCallerContext::for_plugin(
        1,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("vars-plugin")
    .with_allowed_variables(Arc::new(allowed));

    // Per-plugin override takes precedence over global
    let got = decode_postcard::<VariableGetResponse>(
        &svc.call_with_context(
            &caller,
            "get",
            encode_postcard(&VariableGetRequest {
                key: "API_URL".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(got.value, Some("https://scoped.example.com".to_owned()));

    // Dynamic provider fallback works
    let dyn_got = decode_postcard::<VariableGetResponse>(
        &svc.call_with_context(
            &caller,
            "get",
            encode_postcard(&VariableGetRequest {
                key: "DYNAMIC".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(dyn_got.value, Some("dyn:vars-plugin".to_owned()));

    // Denied variable rejected with structured message
    let err = svc
        .call_with_context(
            &caller,
            "get",
            encode_postcard(&VariableGetRequest {
                key: "SECRET_TOKEN".to_owned(),
            })
            .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("vars-plugin") && err.contains("allowed_variables"),
        "{err}"
    );

    // list_keys returns only allowlisted static keys
    let list = decode_postcard::<VariableListKeysResponse>(
        &svc.call_with_context(&caller, "list_keys", encode_postcard(&()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list.keys, vec!["API_URL".to_owned()]);
}

#[tokio::test]
async fn variables_list_keys_handles_empty_allowlist_scoped_overrides_and_unrestricted_caller() {
    let vars = VariablesStore::new()
        .with_var("Z_KEY", "z")
        .with_var("A_KEY", "a")
        .with_var("M_KEY", "m")
        .with_var("A_KEY", "a2")
        .with_plugin_var("p1", "M_KEY", "m_override")
        .with_plugin_var("p1", "B_SCOPED", "b");
    let svc = variables_rpc_service(vars.clone());

    // Empty allowlist returns empty list immediately.
    let empty_caller = WasmRpcCallerContext::for_plugin(
        1,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("p1")
    .with_allowed_variables(Arc::new(HashSet::new()));
    let empty_list = decode_postcard::<VariableListKeysResponse>(
        &svc.call_with_context(&empty_caller, "list_keys", encode_postcard(&()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(empty_list.keys.is_empty());

    // Allowlist smaller than store size probes directly and returns sorted matches.
    let small_allow: HashSet<String> = ["Z_KEY", "B_SCOPED", "NON_EXISTENT"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let small_caller = WasmRpcCallerContext::for_plugin(
        2,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("p1")
    .with_allowed_variables(Arc::new(small_allow));
    let small_list = decode_postcard::<VariableListKeysResponse>(
        &svc.call_with_context(&small_caller, "list_keys", encode_postcard(&()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        small_list.keys,
        vec!["B_SCOPED".to_owned(), "Z_KEY".to_owned()]
    );

    // Allowlist larger than store size takes store-scan branch and returns sorted matches.
    let mut large_allow: HashSet<String> = (0..16).map(|i| format!("MISSING_{i}")).collect();
    large_allow.insert("M_KEY".to_owned());
    large_allow.insert("B_SCOPED".to_owned());
    large_allow.insert("A_KEY".to_owned());
    assert_eq!(
        vars.keys_for_plugin_allowed(Some("p1"), &large_allow),
        vec![
            "A_KEY".to_owned(),
            "B_SCOPED".to_owned(),
            "M_KEY".to_owned()
        ]
    );

    // Unrestricted host caller (`allowed_variables == None`) sees all global keys sorted.
    let host_caller = WasmRpcCallerContext::host();
    let host_list = decode_postcard::<VariableListKeysResponse>(
        &svc.call_with_context(&host_caller, "list_keys", encode_postcard(&()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        host_list.keys,
        vec!["A_KEY".to_owned(), "M_KEY".to_owned(), "Z_KEY".to_owned()]
    );
    assert_eq!(
        vars.keys_for_plugin(Some("p1")),
        vec![
            "A_KEY".to_owned(),
            "B_SCOPED".to_owned(),
            "M_KEY".to_owned(),
            "Z_KEY".to_owned()
        ]
    );
}
