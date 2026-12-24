use cordis_cli::runtime::include::{ConfigValue, PatchOptions, apply_patches, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths, validate_mode_name};
use std::collections::HashMap;

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

#[test]
fn validates_mode_names_and_resolves_overlay_paths() {
  assert!(validate_mode_name("dev").is_ok());
  assert!(validate_mode_name("prod-us_1").is_ok());
  assert!(validate_mode_name("").is_err());
  assert!(validate_mode_name("../evil").is_err());
  assert!(validate_mode_name("a/b").is_err());
  assert!(validate_mode_name("a\\b").is_err());
  assert!(validate_mode_name(".").is_err());
  assert!(validate_mode_name("a..b").is_err());

  let no_mode = resolve_overlay_paths("/app/cordis.yml", None).expect("valid");
  assert_eq!(no_mode, [Some("/app/cordis.local.yml".into()), None, None]);

  let with_mode = resolve_overlay_paths("/app/cordis.yml", Some("dev")).expect("valid");
  assert_eq!(with_mode, [Some("/app/cordis.local.yml".into()), Some("/app/cordis.dev.yml".into()), Some("/app/cordis.dev.local.yml".into()),]);
}

#[test]
fn applies_overlay_layers_and_patches() {
  let base = vec![
    obj([("id", ConfigValue::String("a".into())), ("name", ConfigValue::String("alpha".into())), ("config", obj([("host", ConfigValue::String("0.0.0.0".into())), ("port", ConfigValue::Int(8080))]))]),
    obj([("id", ConfigValue::String("b".into())), ("name", ConfigValue::String("beta".into()))]),
  ];

  let overlay = parse_overlay_yaml(
    "cordis.dev.yml", r#"
- id: a
  config:
    port: 9090
- id: b
  disabled: true
- id: c
  name: gamma
"#,
  )
  .expect("overlay yaml");

  let patches = overlay_layers_to_patches(&base, &[&overlay]);
  let patched = apply_patches(&base, &patches);
  assert_eq!(patched.data.len(), 3);
  assert_eq!(patched.data[0].get("config").and_then(|c| c.get("host")), Some(&ConfigValue::String("0.0.0.0".into())));
  assert_eq!(patched.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9090)));
  assert_eq!(patched.data[1].get("disabled"), Some(&ConfigValue::Bool(true)));
  assert_eq!(patched.data[2].get("id"), Some(&ConfigValue::String("c".into())));

  // Programmatic patch overrides "c"
  let updated = apply_patches(&patched.data, &[PatchOptions { id: Some("c".into()), insert: None, name: None, overrides: HashMap::from([("disabled".into(), ConfigValue::Bool(true))]) }]);
  assert_eq!(updated.data.len(), 3);
  assert_eq!(updated.data[2].get("disabled"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn insert_patch_validates_target_group_name_and_kind() {
  let base = vec![
    obj([
      ("id", ConfigValue::String("g1".into())),
      ("name", ConfigValue::String("@cordisjs/group".into())),
      ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("m1".into())), ("name", ConfigValue::String("leaf".into()))])])),
    ]),
    obj([("id", ConfigValue::String("s1".into())), ("name", ConfigValue::String("service".into())), ("config", obj([("port", ConfigValue::Int(8080))]))]),
  ];

  let new_member = obj([("id", ConfigValue::String("m2".into())), ("name", ConfigValue::String("leaf".into()))]);

  // 1. Mismatched `name` emits mismatch warning and does not mutate group members.
  let mismatch = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("other-group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert_eq!(mismatch.warnings.len(), 1);
  assert!(mismatch.warnings[0].format.contains("patch name mismatch for %C: expected %C"), "unexpected warning: {:?}", mismatch.warnings[0]);
  assert_eq!(cordis_cli::runtime::include::group_members(&mismatch.data[0]).map(<[_]>::len), Some(1), "mismatched insert patch must not mutate group members");

  // 2. Matching `name` inserts cleanly with no warnings.
  let matched = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: Some("@cordisjs/group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert!(matched.warnings.is_empty(), "warnings: {:?}", matched.warnings);
  assert_eq!(cordis_cli::runtime::include::group_members(&matched.data[0]).map(<[_]>::len), Some(2));

  // 3. `name: None` continues to insert cleanly.
  let unnamed = apply_patches(&base, &[PatchOptions { id: Some("g1".into()), name: None, insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert!(unnamed.warnings.is_empty(), "warnings: {:?}", unnamed.warnings);
  assert_eq!(cordis_cli::runtime::include::group_members(&unnamed.data[0]).map(<[_]>::len), Some(2));

  // 4. Missing target vs. non-group target emit distinct warnings without mutating.
  let missing = apply_patches(&base, &[PatchOptions { id: Some("missing".into()), name: Some("@cordisjs/group".into()), insert: Some(vec![new_member.clone()]), overrides: HashMap::new() }]);
  assert_eq!(missing.warnings.len(), 1);
  assert!(missing.warnings[0].format.contains("not found"), "unexpected warning: {:?}", missing.warnings[0]);

  let non_group = apply_patches(&base, &[PatchOptions { id: Some("s1".into()), name: Some("service".into()), insert: Some(vec![new_member]), overrides: HashMap::new() }]);
  assert_eq!(non_group.warnings.len(), 1);
  assert!(non_group.warnings[0].format.contains("not a group"), "unexpected warning: {:?}", non_group.warnings[0]);
  assert_eq!(non_group.data, base);
}

#[test]
fn apply_patches_handles_large_indexed_trees_nested_inserts_and_chained_overrides() {
  let mut base: Vec<ConfigValue> =
    (0..200).map(|i| obj([("id", ConfigValue::String(format!("svc-{i}"))), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(5000 + i))]))])).collect();
  base.push(obj([
    ("id", ConfigValue::String("grp-root".into())),
    ("name", ConfigValue::String("@cordisjs/group".into())),
    (
      "config",
      ConfigValue::Array(vec![obj([
        ("id", ConfigValue::String("grp-nested".into())),
        ("name", ConfigValue::String("@cordisjs/group".into())),
        ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("deep-0".into())), ("name", ConfigValue::String("leaf".into()))])])),
      ])]),
    ),
  ]));

  let mut patches = Vec::new();
  // Patch every 10th top-level entry + insert into nested group + patch newly inserted member + insert top-level and patch it.
  for i in (0..200).step_by(10) {
    let mut p = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
    p.set_override("disabled".into(), ConfigValue::Bool(true));
    patches.push(p);
  }
  patches.push(PatchOptions {
    id: Some("grp-nested".into()),
    name: Some("@cordisjs/group".into()),
    insert: Some(vec![obj([("id", ConfigValue::String("deep-inserted".into())), ("name", ConfigValue::String("leaf".into()))])]),
    overrides: HashMap::new(),
  });
  let mut patch_inserted = PatchOptions { id: Some("deep-inserted".into()), name: Some("leaf".into()), ..PatchOptions::default() };
  patch_inserted.set_override("disabled".into(), ConfigValue::Bool(true));
  patches.push(patch_inserted);
  patches.push(PatchOptions {
    id: None,
    name: None,
    insert: Some(vec![obj([("id", ConfigValue::String("top-inserted".into())), ("name", ConfigValue::String("extra".into()))])]),
    overrides: HashMap::new(),
  });
  let mut patch_top = PatchOptions { id: Some("top-inserted".into()), ..PatchOptions::default() };
  patch_top.set_override("disabled".into(), ConfigValue::Bool(false));
  patches.push(patch_top);

  let res = apply_patches(&base, &patches);
  assert!(res.warnings.is_empty(), "expected zero warnings, got: {:?}", res.warnings);
  assert_eq!(res.data.len(), 202);
  for i in (0..200).step_by(10) {
    assert_eq!(res.data[i].get("disabled"), Some(&ConfigValue::Bool(true)));
  }
  assert_eq!(res.data[201].get("disabled"), Some(&ConfigValue::Bool(false)));
  let root_members = cordis_cli::runtime::include::group_members(&res.data[200]).expect("grp-root members");
  let nested_members = cordis_cli::runtime::include::group_members(&root_members[0]).expect("grp-nested members");
  assert_eq!(nested_members.len(), 2);
  assert_eq!(nested_members[1].get("id"), Some(&ConfigValue::String("deep-inserted".into())));
  assert_eq!(nested_members[1].get("disabled"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn apply_patches_handles_non_structural_config_and_structural_id_group_updates() {
  let base = vec![
    obj([("id", ConfigValue::String("svc".into())), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(8080))]))]),
    obj([
      ("id", ConfigValue::String("grp".into())),
      ("name", ConfigValue::String("@cordisjs/group".into())),
      ("config", ConfigValue::Array(vec![obj([("id", ConfigValue::String("m1".into())), ("name", ConfigValue::String("leaf".into()))])])),
    ]),
  ];

  // Duplicate set_override on the same key applies last-write-wins, and non-structural config patch preserves group index.
  let mut p1 = PatchOptions { id: Some("svc".into()), ..PatchOptions::default() };
  p1.set_override("config".into(), obj([("port", ConfigValue::Int(9000))]));
  p1.set_override("config".into(), obj([("port", ConfigValue::Int(9001))]));

  // Structural id rename followed by patching the renamed id.
  let mut p2 = PatchOptions { id: Some("m1".into()), ..PatchOptions::default() };
  p2.set_override("id".into(), ConfigValue::String("m1-renamed".into()));
  let mut p3 = PatchOptions { id: Some("m1-renamed".into()), ..PatchOptions::default() };
  p3.set_override("disabled".into(), ConfigValue::Bool(true));

  let res = apply_patches(&base, &[p1, p2, p3]);
  assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
  assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9001)));
  let members = cordis_cli::runtime::include::group_members(&res.data[1]).expect("group members");
  assert_eq!(members[0].get("id"), Some(&ConfigValue::String("m1-renamed".into())));
  assert_eq!(members[0].get("disabled"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn stress_incremental_id_index_and_o1_set_override() {
  const N: usize = 5_000;
  let mut base: Vec<ConfigValue> =
    (0..N).map(|i| obj([("id", ConfigValue::String(format!("svc-{i}"))), ("name", ConfigValue::String("demo".into())), ("config", obj([("port", ConfigValue::Int(i as i64))]))])).collect();
  base.push(obj([
    ("id", ConfigValue::String("grp-swap".into())),
    ("name", ConfigValue::String("@cordisjs/group".into())),
    (
      "config",
      ConfigValue::Array(vec![
        obj([("id", ConfigValue::String("old-child-0".into())), ("name", ConfigValue::String("leaf".into()))]),
        obj([("id", ConfigValue::String("old-child-1".into())), ("name", ConfigValue::String("leaf".into()))]),
      ]),
    ),
  ]));

  // O(1) set_override stress: 10,000 repeated overwrites on a single PatchOptions stays deduplicated in HashMap.
  let mut multi = PatchOptions { id: Some("svc-0".into()), ..PatchOptions::default() };
  for k in 0..10_000i64 {
    multi.set_override("config".into(), obj([("port", ConfigValue::Int(k))]));
  }
  assert_eq!(multi.overrides.len(), 1);

  let mut patches = vec![multi];
  // Rename 2,000 entries and immediately patch each renamed ID — would be O(N * 2,000) with full-tree reindex.
  for i in 1..=2_000 {
    let mut rename = PatchOptions { id: Some(format!("svc-{i}")), ..PatchOptions::default() };
    rename.set_override("id".into(), ConfigValue::String(format!("renamed-{i}")));
    patches.push(rename);

    let mut follow = PatchOptions { id: Some(format!("renamed-{i}")), ..PatchOptions::default() };
    follow.set_override("disabled".into(), ConfigValue::Bool(true));
    patches.push(follow);
  }

  // Replace group subtree config incrementally, verify old child IDs are evicted and new child IDs are indexed.
  let mut swap_grp = PatchOptions { id: Some("grp-swap".into()), ..PatchOptions::default() };
  swap_grp.set_override("config".into(), ConfigValue::Array(vec![obj([("id", ConfigValue::String("new-child-0".into())), ("name", ConfigValue::String("leaf".into()))])]));
  patches.push(swap_grp);

  let mut patch_new_child = PatchOptions { id: Some("new-child-0".into()), ..PatchOptions::default() };
  patch_new_child.set_override("disabled".into(), ConfigValue::Bool(true));
  patches.push(patch_new_child);

  let mut patch_evicted = PatchOptions { id: Some("old-child-0".into()), ..PatchOptions::default() };
  patch_evicted.set_override("disabled".into(), ConfigValue::Bool(true));
  patches.push(patch_evicted);

  let res = apply_patches(&base, &patches);
  // Only the evicted old-child-0 patch should warn.
  assert_eq!(res.warnings.len(), 1, "expected only evicted child warning, got: {:?}", res.warnings);
  assert!(res.warnings[0].args.iter().any(|a| a == "old-child-0"));
  assert_eq!(res.data[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(9_999)));
  for (i, item) in res.data.iter().enumerate().take(2_001).skip(1) {
    assert_eq!(item.get("id"), Some(&ConfigValue::String(format!("renamed-{i}"))));
    assert_eq!(item.get("disabled"), Some(&ConfigValue::Bool(true)));
  }
  let members = cordis_cli::runtime::include::group_members(&res.data[N]).expect("grp-swap members");
  assert_eq!(members.len(), 1);
  assert_eq!(members[0].get("id"), Some(&ConfigValue::String("new-child-0".into())));
  assert_eq!(members[0].get("disabled"), Some(&ConfigValue::Bool(true)));
}
