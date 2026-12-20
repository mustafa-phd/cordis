use std::collections::BTreeMap;

use cordis_config_core::group::GroupAction;
use cordis_config_core::isolate::{IsolatePlan, IsolateSnapshot, IsolateTarget, ProviderSnapshot};
use cordis_config_core::journal::{ChangeValue, Journal, JournalRecord, ParentTarget};
use cordis_config_core::patch::{
    EmbeddedKey, EntryOwner, PatchIndex, PatchOptions, PatchResult, RouteResult,
};
use cordis_config_core::value::{ConfigValue, PathSegment};
use cordis_config_core::wire::{
    apply_journal_bytes, apply_patches_bytes, diff_group_bytes, dump_yaml_bytes, parse_yaml_bytes,
    plan_isolate_bytes, reconcile_journal_bytes, route_journal_bytes, seek_bytes, seek_expr_bytes,
    ApplyJournalRequest, ApplyJournalResponse, ApplyPatchesRequest, DiffGroupRequest,
    HandleSeekExprRequest, ParsedYamlDocument, ReconcileRequest, ReconcileResponse,
    RouteJournalRequest, SeekExprRequest, SeekRequest,
};
use cordis_config_core::yaml::{ParsedDocument, Utf16Range};
use cordis_config_core::{decode_wire, encode_wire};

fn obj(entries: Vec<(&str, ConfigValue)>) -> ConfigValue {
    ConfigValue::Object(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

#[test]
fn postcard_roundtrip_all_config_value_variants() {
    let val = ConfigValue::Object(vec![
        ("null".into(), ConfigValue::Null),
        ("bool_t".into(), ConfigValue::Bool(true)),
        ("bool_f".into(), ConfigValue::Bool(false)),
        ("int_zero".into(), ConfigValue::Int(0)),
        ("int_pos".into(), ConfigValue::Int(9_007_199_254_740_991)),
        ("int_neg".into(), ConfigValue::Int(-9_007_199_254_740_991)),
        ("float".into(), ConfigValue::Float(std::f64::consts::PI)),
        ("string".into(), ConfigValue::String("héllo 🚀".into())),
        (
            "array".into(),
            ConfigValue::Array(vec![
                ConfigValue::Int(-1),
                ConfigValue::String("x".into()),
                ConfigValue::Null,
            ]),
        ),
        ("js_expr".into(), ConfigValue::JsExpr("1 + foo".into())),
        (
            "raw".into(),
            ConfigValue::RawValue(Box::new(ConfigValue::Array(vec![ConfigValue::Int(42)]))),
        ),
        ("opaque".into(), ConfigValue::Opaque(999_999_999_999)),
    ]);

    let bytes = encode_wire(&val).expect("encode ConfigValue");
    let decoded: ConfigValue = decode_wire(&bytes).expect("decode ConfigValue");
    assert_eq!(val, decoded);
}

#[test]
fn postcard_roundtrip_path_segments() {
    let path = vec![
        PathSegment::Index(0),
        PathSegment::Key("config".into()),
        PathSegment::Key("hosts".into()),
        PathSegment::Index(128),
    ];
    let bytes = encode_wire(&path).expect("encode PathSegment");
    let decoded: Vec<PathSegment> = decode_wire(&bytes).expect("decode PathSegment");
    assert_eq!(path, decoded);
}

#[test]
fn postcard_diff_group_bytes_roundtrip() {
    let req = DiffGroupRequest {
        prev: vec![
            obj(vec![
                ("id", ConfigValue::String("a".into())),
                ("name", ConfigValue::String("./a".into())),
                ("config", ConfigValue::Opaque(1)),
            ]),
            obj(vec![
                ("id", ConfigValue::String("b".into())),
                ("name", ConfigValue::String("./b".into())),
                ("config", ConfigValue::Int(1)),
            ]),
            obj(vec![
                ("id", ConfigValue::String("c".into())),
                ("name", ConfigValue::String("./c".into())),
            ]),
        ],
        next: vec![
            obj(vec![
                ("id", ConfigValue::String("a".into())),
                ("name", ConfigValue::String("./a".into())),
                ("config", ConfigValue::Opaque(1)),
            ]),
            obj(vec![
                ("id", ConfigValue::String("b".into())),
                ("name", ConfigValue::String("./b".into())),
                ("config", ConfigValue::Int(2)),
            ]),
            obj(vec![
                ("id", ConfigValue::String("d".into())),
                ("name", ConfigValue::String("./d".into())),
            ]),
        ],
    };

    let req_bytes = encode_wire(&req).unwrap();
    let res_bytes = diff_group_bytes(&req_bytes).unwrap();
    let actions: Vec<GroupAction> = decode_wire(&res_bytes).unwrap();
    assert_eq!(actions.len(), 3);
    assert!(matches!(&actions[0], GroupAction::Update { id, .. } if id == "b"));
    assert!(matches!(&actions[1], GroupAction::Create { id, .. } if id == "d"));
    assert!(matches!(&actions[2], GroupAction::Remove { id } if id == "c"));
}

#[test]
fn postcard_plan_isolate_bytes_roundtrip() {
    let mut parent_map = BTreeMap::new();
    parent_map.insert("http".into(), 1);
    let mut old_map = BTreeMap::new();
    old_map.insert("http".into(), 1);
    let mut spec_isolate = BTreeMap::new();
    spec_isolate.insert("http".into(), IsolateTarget::Local);
    spec_isolate.insert("db".into(), IsolateTarget::Global("shared".into()));
    let mut existing_global_realms = BTreeMap::new();
    existing_global_realms.insert(("db".into(), "shared".into()), 2);
    let mut providers = BTreeMap::new();
    providers.insert(
        ("http".into(), 1),
        ProviderSnapshot {
            has_fiber: true,
            inside: true,
        },
    );

    let snapshot = IsolateSnapshot {
        parent_map,
        old_map,
        spec_isolate,
        existing_local_realms: BTreeMap::new(),
        existing_global_realms,
        spec_realm: 3,
        next_realm_id: 4,
        providers,
    };

    let req_bytes = encode_wire(&snapshot).unwrap();
    let res_bytes = plan_isolate_bytes(&req_bytes).unwrap();
    let plan: IsolatePlan = decode_wire(&res_bytes).unwrap();
    assert_eq!(plan.new_local_realms.len(), 1);
    assert_eq!(plan.new_local_realms[0].name, "http");
    assert_eq!(plan.new_local_realms[0].realm_id, 4);
    assert_eq!(plan.transfers.len(), 1);
    assert_eq!(plan.notifications.len(), 1);
}

#[test]
fn postcard_journal_and_patch_wire_operations() {
    let data = vec![obj(vec![
        ("id", ConfigValue::String("a".into())),
        ("name", ConfigValue::String("./a".into())),
        ("config", obj(vec![("port", ConfigValue::Int(80))])),
    ])];

    let mut journal = Journal::new();
    journal.set(
        "a",
        JournalRecord::Upsert {
            created: false,
            parent: ParentTarget::Unchanged,
            position: Some(0),
            changes: vec![
                ("disabled".into(), ChangeValue::Set(ConfigValue::Bool(true))),
                ("extra".into(), ChangeValue::Delete),
            ],
        },
    );
    journal.set(
        "b",
        JournalRecord::Upsert {
            created: true,
            parent: ParentTarget::Root,
            position: None,
            changes: vec![(
                "name".into(),
                ChangeValue::Set(ConfigValue::String("./b".into())),
            )],
        },
    );
    journal.set("c", JournalRecord::Remove);

    let apply_req = ApplyJournalRequest {
        data: data.clone(),
        journal: journal.clone(),
        patch_index: None,
        file_owned_only: false,
    };
    let apply_res: ApplyJournalResponse =
        decode_wire(&apply_journal_bytes(&encode_wire(&apply_req).unwrap()).unwrap()).unwrap();
    assert_eq!(apply_res.data.len(), 2);
    assert!(apply_res.warnings.is_empty());

    let patches = vec![PatchOptions {
        id: Some("a".into()),
        insert: None,
        name: None,
        overrides: vec![("disabled".into(), ConfigValue::Bool(false))],
    }];
    let patch_req = ApplyPatchesRequest {
        data: data.clone(),
        patches: patches.clone(),
    };
    let patch_res: PatchResult =
        decode_wire(&apply_patches_bytes(&encode_wire(&patch_req).unwrap()).unwrap()).unwrap();
    assert_eq!(patch_res.data.len(), 1);
    assert!(patch_res.warnings.is_empty());

    // Verify PatchIndex round-trip including all EntryOwner & EmbeddedKey variants
    let mut owners = BTreeMap::new();
    owners.insert("a".into(), EntryOwner::File);
    owners.insert("b".into(), EntryOwner::Patch { index: 0 });
    owners.insert(
        "c".into(),
        EntryOwner::Embedded {
            index: 1,
            key: EmbeddedKey::Insert,
        },
    );
    owners.insert(
        "d".into(),
        EntryOwner::Embedded {
            index: 2,
            key: EmbeddedKey::Config,
        },
    );
    let mut keys = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("disabled".into(), 0usize);
    keys.insert("a".into(), inner);
    let index = PatchIndex { owners, keys };
    let index_rt: PatchIndex = decode_wire(&encode_wire(&index).unwrap()).unwrap();
    assert_eq!(index, index_rt);

    let reconcile_req = ReconcileRequest {
        journal: journal.clone(),
        base: data.clone(),
        theirs: data.clone(),
        patch_index: patch_res.index.clone(),
    };
    let reconcile_res: ReconcileResponse =
        decode_wire(&reconcile_journal_bytes(&encode_wire(&reconcile_req).unwrap()).unwrap())
            .unwrap();
    assert!(reconcile_res.conflicts.is_empty());

    let route_req = RouteJournalRequest {
        journal,
        data,
        patches,
    };
    let route_res: RouteResult =
        decode_wire(&route_journal_bytes(&encode_wire(&route_req).unwrap()).unwrap()).unwrap();
    assert!(route_res.patched);
    assert!(route_res.warnings.is_empty());
}

#[test]
fn postcard_yaml_and_stateful_handle_roundtrip() {
    let content = [
        "- id: a",
        "  name: ./test",
        "  disabled: !!js \"1 + foo\"",
        "- id: b",
        "  name: ./test",
        "  disabled: !!js \"2 + bar\"",
        "",
    ]
    .join("\n");

    let parsed: ParsedDocument =
        decode_wire(&parse_yaml_bytes(&encode_wire(&content).unwrap()).unwrap()).unwrap();
    assert!(parsed.errors.is_empty());

    let dumped: String =
        decode_wire(&dump_yaml_bytes(&encode_wire(&parsed.value).unwrap()).unwrap()).unwrap();
    assert!(dumped.contains("!!js"));

    let path_a = vec![PathSegment::Index(0), PathSegment::Key("disabled".into())];
    let path_b = vec![PathSegment::Index(1), PathSegment::Key("disabled".into())];

    let one_shot_range: Option<Utf16Range> = decode_wire(
        &seek_bytes(
            &encode_wire(&SeekRequest {
                content: content.clone(),
                path: path_a.clone(),
            })
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(one_shot_range.is_some());

    let one_shot_pos: Option<usize> = decode_wire(
        &seek_expr_bytes(
            &encode_wire(&SeekExprRequest {
                content: content.clone(),
                path: path_a.clone(),
                expr: "1 + foo".into(),
                offset: 4,
            })
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(one_shot_pos, content.find("foo"));

    // Stateful handle produces identical results for single and batch seeks
    let handle = ParsedYamlDocument::new(content.clone());
    let handle_range: Option<Utf16Range> =
        decode_wire(&handle.seek_bytes(&encode_wire(&path_a).unwrap()).unwrap()).unwrap();
    assert_eq!(handle_range, one_shot_range);

    let handle_pos: Option<usize> = decode_wire(
        &handle
            .seek_expr_bytes(
                &encode_wire(&HandleSeekExprRequest {
                    path: path_a.clone(),
                    expr: "1 + foo".into(),
                    offset: 4,
                })
                .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(handle_pos, one_shot_pos);

    let batch_res: Vec<Option<usize>> = decode_wire(
        &handle
            .seek_expr_batch_bytes(
                &encode_wire(&vec![
                    HandleSeekExprRequest {
                        path: path_a,
                        expr: "1 + foo".into(),
                        offset: 4,
                    },
                    HandleSeekExprRequest {
                        path: path_b,
                        expr: "2 + bar".into(),
                        offset: 4,
                    },
                ])
                .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(batch_res, vec![content.find("foo"), content.find("bar")]);
}
