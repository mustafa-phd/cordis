use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_cli::{
    CliAction, SchemaOptions, WorkerConfig, export_config_json_schema, parse_args, run_schema,
};
use sonic_rs::{JsonContainerTrait, JsonValueTrait};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_temp_dir(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-cli-schema-test-{prefix}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn args(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|s| (*s).to_string()).collect()
}

const EXPECTED_BUILTIN_SERVICES: &[&str] = &[
    "@cordisjs/env",
    "@cordisjs/fs",
    "@cordisjs/hmr",
    "@cordisjs/http",
    "@cordisjs/logger",
    "@cordisjs/package-manager",
    "@cordisjs/server",
    "@cordisjs/ssr",
    "@cordisjs/template",
    "@cordisjs/timer",
];

#[test]
fn cli_parses_schema_subcommand_options() {
    assert_eq!(
        parse_args(&args(&["schema"]), WorkerConfig::default(), false).unwrap(),
        CliAction::Schema(SchemaOptions {
            out_path: None,
            service: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&["schema", "-o", "schemas/cordis.schema.json"]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Schema(SchemaOptions {
            out_path: Some("schemas/cordis.schema.json".to_string()),
            service: None,
        })
    );

    assert_eq!(
        parse_args(
            &args(&[
                "schema",
                "--out",
                "out/server.schema.json",
                "--service",
                "@cordisjs/server",
            ]),
            WorkerConfig::default(),
            false
        )
        .unwrap(),
        CliAction::Schema(SchemaOptions {
            out_path: Some("out/server.schema.json".to_string()),
            service: Some("@cordisjs/server".to_string()),
        })
    );

    // Reject empty `--out` and empty `--service` values.
    assert!(
        parse_args(
            &args(&["schema", "--out", ""]),
            WorkerConfig::default(),
            false
        )
        .is_err()
    );
    assert!(parse_args(&args(&["schema", "--out"]), WorkerConfig::default(), false).is_err());
    assert!(
        parse_args(
            &args(&["schema", "--service", ""]),
            WorkerConfig::default(),
            false
        )
        .is_err()
    );
    assert!(
        parse_args(
            &args(&["schema", "--service"]),
            WorkerConfig::default(),
            false
        )
        .is_err()
    );
}

#[test]
fn export_root_config_json_schema_is_valid_draft_2020_12_and_deterministic() {
    let first = export_config_json_schema(None).expect("root schema export should succeed");
    let second = export_config_json_schema(None).expect("second root schema export should succeed");
    assert_eq!(
        first, second,
        "exported root JSON Schema must be deterministic"
    );

    let doc: sonic_rs::Value = sonic_rs::from_str(&first).expect("valid JSON parsed by sonic-rs");
    assert_eq!(
        doc.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(doc.get("type").and_then(|v| v.as_str()), Some("array"));

    let items = doc.get("items").expect("root schema must define items");
    assert_eq!(items.get("type").and_then(|v| v.as_str()), Some("object"));
    assert_eq!(
        items.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Verify top-level cordis.yml entry properties from root_entry_schema() + decl_wasm_manifest_schema().
    let props = items
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("items.properties must be an object");
    for key in [
        "id",
        "name",
        "disabled",
        "config",
        "config_schema",
        "configSchema",
        "when",
        "inject",
        "events",
        "allowed_events",
        "allowed_outbound_hosts",
        "allowedOutboundHosts",
        "allowed_env",
        "allowedEnv",
        "allowed_kv_stores",
        "allowedKvStores",
        "allowed_variables",
        "allowedVariables",
        "fs_root",
        "fsRoot",
        "profile",
        "limits",
        "wasi",
        "sha256",
        "expected_sha256",
        "blake3",
        "expected_blake3",
        "signature",
        "source",
        "output",
        "artifact",
        "watch",
        "build",
    ] {
        assert!(
            props.get(&key).is_some(),
            "expected root entry property `{key}` in items.properties"
        );
    }

    // Verify unused phantom fields are no longer advertised.
    for removed in ["fs_allow", "fs_deny"] {
        assert!(
            props.get(&removed).is_none(),
            "removed phantom property `{removed}` must not appear in items.properties"
        );
    }

    // Verify deterministic `allOf` branches covering `$group` and every built-in service.
    let all_of = items
        .get("allOf")
        .and_then(|v| v.as_array())
        .expect("items.allOf must be an array");

    let mut branch_names = Vec::with_capacity(all_of.len());
    for branch in all_of.iter() {
        let name_const = branch
            .get("if")
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("name"))
            .and_then(|v| v.get("const"))
            .and_then(|v| v.as_str())
            .expect("each allOf branch must match properties.name.const");
        let then_config = branch
            .get("then")
            .and_then(|v| v.get("properties"))
            .and_then(|v| v.get("config"))
            .expect("each allOf branch must constrain then.properties.config");
        if name_const == "@cordisjs/group" {
            assert_eq!(then_config.get("$ref").and_then(|v| v.as_str()), Some("#"));
        } else {
            let any_of = then_config
                .get("anyOf")
                .and_then(|v| v.as_array())
                .expect("service config branch must use anyOf [object, null]");
            assert_eq!(any_of.len(), 2);
            // Embedded subschema should not repeat `$schema`.
            assert!(any_of[0].get("$schema").is_none());
            assert_eq!(
                any_of[0].get("type").and_then(|v| v.as_str()),
                Some("object")
            );
            assert_eq!(any_of[1].get("type").and_then(|v| v.as_str()), Some("null"));
        }
        branch_names.push(name_const);
    }

    let mut expected_order = vec!["@cordisjs/group"];
    expected_order.extend_from_slice(EXPECTED_BUILTIN_SERVICES);
    assert_eq!(
        branch_names, expected_order,
        "allOf branches must include @cordisjs/group followed by sorted built-in services"
    );
}

#[test]
fn export_builtin_service_schema_and_reject_unknown_service() {
    for service in EXPECTED_BUILTIN_SERVICES {
        let raw = export_config_json_schema(Some(service))
            .unwrap_or_else(|err| panic!("expected schema for {service}, got error: {err}"));
        let parsed: sonic_rs::Value =
            sonic_rs::from_str(&raw).expect("service schema must be valid JSON");
        assert_eq!(
            parsed.get("$schema").and_then(|v| v.as_str()),
            Some("https://json-schema.org/draft/2020-12/schema")
        );
        assert_eq!(parsed.get("type").and_then(|v| v.as_str()), Some("object"));
    }

    // Spot-check `@cordisjs/server` and `@cordisjs/http` specific properties.
    let server_raw = export_config_json_schema(Some("@cordisjs/server")).unwrap();
    let server_doc: sonic_rs::Value = sonic_rs::from_str(&server_raw).unwrap();
    let server_props = server_doc.get("properties").unwrap();
    assert!(server_props.get("host").is_some());
    assert!(server_props.get("port").is_some());

    let http_raw = export_config_json_schema(Some("@cordisjs/http")).unwrap();
    let http_doc: sonic_rs::Value = sonic_rs::from_str(&http_raw).unwrap();
    let http_props = http_doc.get("properties").unwrap();
    assert!(http_props.get("base_url").is_some());
    assert!(http_props.get("redirect").is_some());

    // Unknown service returns clear error listing valid services.
    let err = export_config_json_schema(Some("@cordisjs/nonexistent"))
        .expect_err("unknown service must error");
    assert!(
        err.contains("@cordisjs/nonexistent"),
        "error should mention unknown service name: {err}"
    );
    for service in EXPECTED_BUILTIN_SERVICES {
        assert!(
            err.contains(service),
            "error should list valid built-in service `{service}`: {err}"
        );
    }
}

#[test]
fn run_schema_writes_file_with_parent_dirs_and_rejects_empty_out() {
    let dir = create_temp_dir("run-schema");
    let nested_out = dir
        .join("nested")
        .join("schemas")
        .join("cordis.schema.json");

    let out = run_schema(&SchemaOptions {
        out_path: Some(nested_out.to_string_lossy().into_owned()),
        service: None,
    })
    .expect("run_schema with nested --out should succeed");

    assert_eq!(out.out_path.as_deref(), Some(nested_out.as_path()));
    assert_eq!(out.bytes_written, out.schema.len());
    let written = std::fs::read_to_string(&nested_out).expect("written schema file must exist");
    assert_eq!(written, out.schema);

    let parsed: sonic_rs::Value =
        sonic_rs::from_str(&written).expect("written schema file must be valid JSON");
    assert_eq!(
        parsed.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );

    // Empty `--out` rejected cleanly even when called directly.
    let empty_err = run_schema(&SchemaOptions {
        out_path: Some("   ".to_string()),
        service: None,
    })
    .expect_err("empty --out must fail");
    assert!(
        empty_err.contains("--out"),
        "expected --out error message, got: {empty_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cordis_binary_schema_subcommand_stdout_out_service_and_errors() {
    let bin = env!("CARGO_BIN_EXE_cordis");
    let dir = create_temp_dir("bin-schema");

    // 1. `cordis schema` prints valid Draft 2020-12 JSON to stdout.
    let root_out = Command::new(bin)
        .arg("schema")
        .output()
        .expect("spawn cordis schema");
    assert!(
        root_out.status.success(),
        "cordis schema should succeed, stderr: {}",
        String::from_utf8_lossy(&root_out.stderr)
    );
    let root_stdout = String::from_utf8(root_out.stdout).expect("utf-8 stdout");
    let root_doc: sonic_rs::Value =
        sonic_rs::from_str(root_stdout.trim()).expect("stdout must be valid JSON");
    assert_eq!(
        root_doc.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(root_doc.get("type").and_then(|v| v.as_str()), Some("array"));

    // 2. `cordis schema --service @cordisjs/logger` prints service schema to stdout.
    let svc_out = Command::new(bin)
        .args(["schema", "--service", "@cordisjs/logger"])
        .output()
        .expect("spawn cordis schema --service");
    assert!(
        svc_out.status.success(),
        "cordis schema --service @cordisjs/logger should succeed, stderr: {}",
        String::from_utf8_lossy(&svc_out.stderr)
    );
    let svc_stdout = String::from_utf8(svc_out.stdout).expect("utf-8 stdout");
    let svc_doc: sonic_rs::Value =
        sonic_rs::from_str(svc_stdout.trim()).expect("service stdout must be valid JSON");
    assert!(
        svc_doc
            .get("properties")
            .and_then(|p| p.get("level"))
            .is_some()
    );

    // 3. `cordis schema --out <nested/path>` writes file and prints confirmation.
    let out_file = dir.join("deep").join("dir").join("cordis.schema.json");
    let file_out = Command::new(bin)
        .args(["schema", "--out", out_file.to_str().unwrap()])
        .output()
        .expect("spawn cordis schema --out");
    assert!(
        file_out.status.success(),
        "cordis schema --out should succeed, stderr: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let confirm = String::from_utf8(file_out.stdout).expect("utf-8 confirmation");
    assert!(
        confirm.contains("Wrote JSON Schema to"),
        "expected confirmation line on stdout, got: {confirm}"
    );
    let file_contents = std::fs::read_to_string(&out_file).expect("schema file written");
    let file_doc: sonic_rs::Value =
        sonic_rs::from_str(&file_contents).expect("file contents must be valid JSON");
    assert_eq!(
        file_doc.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );

    // 4. Unknown `--service` exits non-zero with helpful stderr listing valid services.
    let unknown_out = Command::new(bin)
        .args(["schema", "--service", "@cordisjs/unknown"])
        .output()
        .expect("spawn cordis schema unknown service");
    assert!(!unknown_out.status.success());
    let unknown_stderr = String::from_utf8(unknown_out.stderr).expect("utf-8 stderr");
    assert!(
        unknown_stderr.contains("@cordisjs/unknown") && unknown_stderr.contains("@cordisjs/server"),
        "expected helpful unknown service error on stderr, got: {unknown_stderr}"
    );

    // 5. Empty `--out` exits non-zero with helpful stderr.
    let empty_out = Command::new(bin)
        .args(["schema", "--out", ""])
        .output()
        .expect("spawn cordis schema empty --out");
    assert!(!empty_out.status.success());
    let empty_stderr = String::from_utf8(empty_out.stderr).expect("utf-8 stderr");
    assert!(
        empty_stderr.contains("--out"),
        "expected --out error on stderr, got: {empty_stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
