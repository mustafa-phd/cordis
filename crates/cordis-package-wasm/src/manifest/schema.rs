/// Static, target-independent [`cordis_spec::SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::{ObjectBuilder, SchemaType};
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = SchemaType::string;
    let s_enum = |vals: &[&str]| SchemaType::one_of(vals.iter().copied());
    let arr = |item: SchemaType| SchemaType::array(item).build();
    let sa = || arr(s());
    let str_or_arr = || SchemaType::union([s(), sa()]);
    let num = |max: Option<i64>| SchemaType::integer_range(Some(0), max);
    let u = || num(None);
    let opt = SchemaType::optional;
    let add_opt = |mut b: ObjectBuilder, keys: &str, ty: &dyn Fn() -> SchemaType| -> ObjectBuilder {
      for k in keys.split_whitespace() {
        b = b.field(k, opt(ty()), false);
      }
      b
    };
    let fixed_bytes = |len: usize| SchemaType::array(num(Some(255))).min_items(len).max_items(len).build();
    let limits = add_opt(
      SchemaType::object().field("max_event_hops", opt(num(Some(255))), false),
      concat!(
        "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions ",
        "max_provided_services maxProvidedServices max_routes_per_plugin max_head_hooks_per_plugin max_slot_providers_per_plugin max_template_helpers_per_plugin max_active_timers ",
        "min_timer_interval_ms event_queue_capacity max_table_elements max_instances ", "max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline ",
        "max_invocations_per_instance max_idle_memory_bytes idle_ttl_ms"
      ),
      &u,
    )
    .build();
    let preopen_dir = SchemaType::object().field("host_path", s(), true).field("guest_path", s(), true).field("mode", opt(s_enum(&["read_only", "read_write"])), false).build();
    let wasi = add_opt(
      add_opt(
        add_opt(
          SchemaType::object().field("stdio_mode", opt(s_enum(&["drop", "bounded_logger"])), false).field("env", opt(SchemaType::map(s())), false).field(
            "preopened_dirs",
            opt(arr(preopen_dir)),
            false,
          ),
          "args allowed_socket_addrs allowed_bind_addrs allowed_dns_hosts",
          &sa,
        ),
        "allow_stdin allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock allow_random allow_tcp allow_udp allow_ip_name_lookup block_private_ips allow_loopback",
        &SchemaType::boolean,
      ),
      "max_stdio_line_bytes max_stdio_buffer_bytes deterministic_random_seed",
      &u,
    )
    .build();
    let sig_body = add_opt(
      SchemaType::object().field("artifact_digest", fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN), true).field("plugin_name", opt(s()), false).field(
        "manifest_digest",
        opt(fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN)),
        false,
      ),
      "not_before expires_at",
      &u,
    )
    .build();
    let sig = SchemaType::object()
      .field("version", num(Some(65535)), true)
      .field("key_id", fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN), true)
      .field("body", sig_body, true)
      .field("signature", fixed_bytes(cordis_integrity::ML_DSA_65_SIGNATURE_LEN), true)
      .build();
    let dep_obj = SchemaType::object().field("name", s(), true).field("path", s(), true).field("expected_blake3", opt(s()), false).build();
    let inject = SchemaType::union([s(), sa(), SchemaType::object().lenient().build()]);
    let b = SchemaType::object().field("inject", opt(inject), false).field("dependencies", opt(arr(dep_obj)), false).field("limits", opt(limits), false).field("wasi", opt(wasi), false).field(
      "signature",
      opt(sig),
      false,
    );
    let b = add_opt(
      b,
      concat!(
        "events allowed_events allowedEvents allowed_outbound_hosts allowedOutboundHosts ", "allowed_env allowedEnv allowed_kv_stores allowedKvStores ",
        "allowed_variables allowedVariables allowed_provides allowedProvides ", "allowed_blob_containers allowedBlobContainers ", "allowed_messaging_topics allowedMessagingTopics ",
        "allowed_sql_databases allowedSqlDatabases allowed_secrets allowedSecrets allowed_secret_reveals allowedSecretReveals"
      ),
      &str_or_arr,
    );
    let b = add_opt(b, "max_provided_services maxProvidedServices", &u);
    let b = add_opt(b, "name fs_root fsRoot profile blake3 expected_blake3 messaging_queue_group messagingQueueGroup", &s);
    let msg_topic_obj = add_opt(SchemaType::object().field("topic", s(), true), "queue_group queueGroup", &s).build();
    let msg_topic_item = SchemaType::union([s(), msg_topic_obj]);
    let msg_topic_field = SchemaType::union([msg_topic_item.clone(), arr(msg_topic_item)]);
    let b = add_opt(b, "messaging_topics messagingTopics", &|| msg_topic_field.clone());
    let route_obj = add_opt(SchemaType::object().field("method", opt(s()), false).field("path", s(), true), "max_body_bytes maxBodyBytes", &u).build();
    let route_item = SchemaType::union([s(), route_obj]);
    let route_field = SchemaType::union([route_item.clone(), arr(route_item)]);
    let b = add_opt(b, "routes http_routes httpRoutes", &|| route_field.clone());
    add_opt(b, "config_schema configSchema", &|| SchemaType::object().lenient().build()).build()
  });
  &SCHEMA
}
