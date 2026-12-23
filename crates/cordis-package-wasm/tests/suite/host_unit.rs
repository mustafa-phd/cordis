use cordis_core::Context;
use cordis_package_wasm::host::{OutboundHostMatcher, WasmRpcService, Wire, format_capability_denial, format_capability_denial_with_source};
use cordis_package_wasm::limits::WasmResourceLimits;
use cordis_package_wasm::{CapabilitySource, WasmCapabilitySet, WasmHostError, WasmRpcCallerContext};
use std::collections::HashSet;
use std::sync::Arc;
use url::Url;

#[test]
fn outbound_host_matcher_exact_wildcard_port_and_scheme_rules() {
  let matcher = OutboundHostMatcher::compile(["api.example.com", "https://secure.example.org:8443", "*.cdn.example.net", "192.0.2.10:8080"]).expect("valid patterns compile");

  assert!(matcher.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("http://API.EXAMPLE.COM/v1").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://other.example.com/v1").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("https://secure.example.org:8443/data").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://secure.example.org:8443/data").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://secure.example.org:9000/data").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("https://img.cdn.example.net/a.png").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://a.b.cdn.example.net/a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://cdn.example.net/a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://evil-cdn.example.net/a.png").unwrap()));

  assert!(matcher.is_allowed(&Url::parse("http://192.0.2.10:8080/ping").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("http://192.0.2.10:8081/ping").unwrap()));

  let empty = OutboundHostMatcher::empty();
  assert!(empty.is_empty());
  assert!(!empty.is_allowed(&Url::parse("https://api.example.com").unwrap()));

  assert!(OutboundHostMatcher::compile(["*"]).is_err());
  assert!(OutboundHostMatcher::compile(["*."]).is_err());
  assert!(OutboundHostMatcher::compile(["   "]).is_err());

  assert!(matcher.is_allowed(&Url::parse("https://api.example.com./v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://API.EXAMPLE.COM./v1").unwrap()));
  assert!(matcher.is_allowed(&Url::parse("https://IMG.CDN.EXAMPLE.NET./a.png").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://localhost/").unwrap()));
  assert!(!matcher.is_allowed(&Url::parse("https://localhost./").unwrap()));
}

#[test]
fn wire_service_registration_lookup_and_unserve_are_o1() {
  let ctx = Context::new();
  let wire = Wire::for_context(&ctx).unwrap();
  assert_eq!(wire.service_count(), 0);
  assert!(wire.get_service("demo").is_none());

  let svc = Arc::new(WasmRpcService::new_sync("demo", |_m, p| Ok(p)));
  let hijack = Arc::new(WasmRpcService::new_sync("demo", |_m, _p| Ok(b"hijacked".to_vec())));
  wire.try_serve(1, "demo", Arc::clone(&svc)).unwrap();
  assert_eq!(wire.service_count(), 1);
  assert!(wire.get_service("demo").is_some());

  // Second owner cannot overwrite or remove the first owner's service.
  let err = wire.try_serve(2, "demo", hijack).unwrap_err();
  assert!(err.contains("already registered"), "{err}");
  assert!(!wire.unserve_owned(2, "demo"));
  assert_eq!(wire.service_count(), 1);

  assert!(wire.unserve_owned(1, "demo"));
  assert_eq!(wire.service_count(), 0);
  assert!(wire.get_service("demo").is_none());
  assert!(!wire.unserve_owned(1, "demo"));
}

#[test]
fn format_capability_denial_includes_plugin_target_and_manifest_field() {
  let msg = format_capability_denial(Some("demo-plugin"), "outbound host", "evil.example.com", "allowed_outbound_hosts");
  assert!(msg.contains("capability denied"));
  assert!(msg.contains("demo-plugin"));
  assert!(msg.contains("evil.example.com"));
  assert!(msg.contains("allowed_outbound_hosts"));
}

#[test]
fn rpc_caller_context_for_plugin_denies_all_five_bridges_by_default_while_host_allows_all() {
  let url = Url::parse("https://api.example.com/v1").unwrap();

  let host = WasmRpcCallerContext::host();
  assert!(host.check_event_capability("any:event").is_ok());
  assert!(host.check_outbound_host(&url).is_ok());
  assert!(host.is_env_key_allowed("SECRET_KEY"));
  assert!(host.check_env_key("SECRET_KEY").is_ok());
  assert!(host.check_kv_store("sessions").is_ok());
  assert!(host.is_variable_allowed("db_token"));
  assert!(host.check_variable("db_token").is_ok());

  let plugin = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_plugin_name("untrusted-plugin");
  assert_eq!(plugin.capability_source(), CapabilitySource::Loader);

  let ev_err = plugin.check_event_capability("any:event").unwrap_err();
  assert!(ev_err.contains("WasmPluginLoader::with_allowed_events") && !ev_err.contains("add to manifest"), "{ev_err}");

  let http_err = plugin.check_outbound_host(&url).unwrap_err();
  assert!(http_err.contains("WasmPluginLoader::with_allowed_outbound_hosts") && !http_err.contains("add to manifest"), "{http_err}");

  assert!(!plugin.is_env_key_allowed("SECRET_KEY"));
  let env_err = plugin.check_env_key("SECRET_KEY").unwrap_err();
  assert!(env_err.contains("WasmPluginLoader::with_allowed_env") && !env_err.contains("add to manifest"), "{env_err}");

  let kv_err = plugin.check_kv_store("sessions").unwrap_err();
  assert!(kv_err.contains("WasmPluginLoader::with_allowed_kv_stores") && !kv_err.contains("add to manifest"), "{kv_err}");

  assert!(!plugin.is_variable_allowed("db_token"));
  let var_err = plugin.check_variable("db_token").unwrap_err();
  assert!(var_err.contains("WasmPluginLoader::with_allowed_variables") && !var_err.contains("add to manifest"), "{var_err}");

  let manifest_plugin = plugin.with_capability_source(CapabilitySource::Manifest);
  let manifest_kv_err = manifest_plugin.check_kv_store("sessions").unwrap_err();
  assert!(manifest_kv_err.contains("add to manifest `allowed_kv_stores`") && !manifest_kv_err.contains("WasmPluginLoader::"), "{manifest_kv_err}");
}

#[test]
fn wasm_capability_set_and_source_aware_denial_hints() {
  let empty = WasmCapabilitySet::deny_all();
  assert!(empty.allowed_events().is_empty());
  assert!(empty.allowed_outbound_hosts().is_empty());
  assert!(empty.allowed_env().is_empty());
  assert!(empty.allowed_kv_stores().is_empty());
  assert!(empty.allowed_variables().is_empty());
  assert!(empty.allowed_provides().is_empty());

  let invalid = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["ftp://bad.example"]);
  assert!(matches!(invalid, Err(WasmHostError::InvalidManifest(_))));

  let configured = WasmCapabilitySet::deny_all()
    .with_allowed_events(["evt:one"])
    .with_allowed_outbound_hosts(["https://api.example.com"])
    .unwrap()
    .with_allowed_outbound_hosts(["https://*.cdn.example.com"])
    .unwrap()
    .with_allowed_env(["APP_ENV"])
    .with_allowed_kv_stores(["cache"])
    .with_allowed_variables(["region"])
    .with_allowed_provides(["custom:echo"]);

  assert!(configured.allowed_events().contains("evt:one"));
  assert!(configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://eu.cdn.example.com/asset").unwrap()));
  assert!(!configured.allowed_outbound_hosts().is_allowed(&Url::parse("https://evil.example.com/").unwrap()));
  assert!(configured.allowed_env().contains("APP_ENV"));
  assert!(configured.allowed_kv_stores().contains("cache"));
  assert!(configured.allowed_variables().contains("region"));
  assert!(configured.allowed_provides().contains("custom:echo"));

  let provide_loader_msg = format_capability_denial_with_source(Some("my-plugin"), "provided service", "custom:echo", "allowed_provides", CapabilitySource::Loader);
  assert!(provide_loader_msg.contains("WasmPluginLoader::with_allowed_provides") && !provide_loader_msg.contains("add to manifest"), "{provide_loader_msg}");

  let loader_msg = format_capability_denial_with_source(Some("my-plugin"), "variable", "secret_key", "allowed_variables", CapabilitySource::Loader);
  assert!(loader_msg.contains("WasmPluginLoader::with_allowed_variables") && !loader_msg.contains("add to manifest"), "{loader_msg}");

  let manifest_msg = format_capability_denial_with_source(Some("my-plugin"), "variable", "secret_key", "allowed_variables", CapabilitySource::Manifest);
  assert!(manifest_msg.contains("add to manifest `allowed_variables`") && !manifest_msg.contains("WasmPluginLoader::"), "{manifest_msg}");
}
