use std::cell::RefCell;
use std::collections::BTreeMap;

use cordis_package_sdk::{__apply_trait_plugin, CordisPlugin, Deserialize, GuestError, Serialize, WasmConfigEntry, WasmConfigField, WasmConfigValue, decode_config_entries, encode};

fn default_greeting() -> String {
  String::from("Hello")
}

fn default_retries() -> u32 {
  3
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct DefaultPluginConfig {
  #[serde(default = "default_greeting")]
  greeting: String,
  #[serde(default = "default_retries")]
  retries: u32,
  #[serde(default)]
  enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RequiredPluginConfig {
  api_key: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct NestedServerConfig {
  host: String,
  port: u16,
  tags: Vec<String>,
  optional_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ComplexPluginConfig {
  greeting: String,
  ratio: f64,
  server: NestedServerConfig,
  matrix: Vec<Vec<i64>>,
  metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PositionalConfig {
  id: u64,
  label: String,
  active: bool,
}

std::thread_local! {
  static CAPTURED_DEFAULT: RefCell<Option<DefaultPluginConfig>> = const { RefCell::new(None) };
  static CAPTURED_UNIT: RefCell<bool> = const { RefCell::new(false) };
  static CAPTURED_COMPLEX: RefCell<Option<ComplexPluginConfig>> = const { RefCell::new(None) };
  static CAPTURED_POSITIONAL: RefCell<Option<PositionalConfig>> = const { RefCell::new(None) };
}

struct UnitPlugin;
impl CordisPlugin for UnitPlugin {
  type Config = ();
  fn apply(_config: Self::Config) -> Result<(), String> {
    CAPTURED_UNIT.with(|c| *c.borrow_mut() = true);
    Ok(())
  }
}

struct DefaultPlugin;
impl CordisPlugin for DefaultPlugin {
  type Config = DefaultPluginConfig;
  fn apply(config: Self::Config) -> Result<(), String> {
    CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = Some(config));
    Ok(())
  }
}

struct RequiredPlugin;
impl CordisPlugin for RequiredPlugin {
  type Config = RequiredPluginConfig;
  fn apply(_config: Self::Config) -> Result<(), String> {
    Ok(())
  }
}

struct ComplexPlugin;
impl CordisPlugin for ComplexPlugin {
  type Config = ComplexPluginConfig;
  fn apply(config: Self::Config) -> Result<(), String> {
    CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = Some(config));
    Ok(())
  }
}

struct PositionalPlugin;
impl CordisPlugin for PositionalPlugin {
  type Config = PositionalConfig;
  fn apply(config: Self::Config) -> Result<(), String> {
    CAPTURED_POSITIONAL.with(|c| *c.borrow_mut() = Some(config));
    Ok(())
  }
}

#[test]
fn apply_trait_plugin_decodes_entry_list_config() {
  CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
  let entries = vec![
    WasmConfigEntry { key: String::from("greeting"), value: WasmConfigValue::String(String::from("Bonjour")), nodes: Vec::new() },
    WasmConfigEntry { key: String::from("retries"), value: WasmConfigValue::Int(7), nodes: Vec::new() },
    WasmConfigEntry { key: String::from("enabled"), value: WasmConfigValue::Bool(true), nodes: Vec::new() },
  ];
  let bytes = encode(&entries).expect("encode entries");
  __apply_trait_plugin::<DefaultPlugin>(&bytes).expect("apply entry-list config");

  let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured config");
  assert_eq!(got, DefaultPluginConfig { greeting: String::from("Bonjour"), retries: 7, enabled: true });
}

#[test]
fn apply_trait_plugin_empty_slice_supports_unit_and_default_structs() {
  CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
  __apply_trait_plugin::<UnitPlugin>(&[]).expect("empty slice should decode unit ()");
  assert!(CAPTURED_UNIT.with(|c| *c.borrow()));

  CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
  __apply_trait_plugin::<DefaultPlugin>(&[]).expect("empty slice should decode #[serde(default)] struct");
  let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured default config");
  assert_eq!(got, DefaultPluginConfig { greeting: String::from("Hello"), retries: 3, enabled: false });

  let err = __apply_trait_plugin::<RequiredPlugin>(&[]).unwrap_err();
  assert!(err.contains("config decode failed"), "unexpected error: {err}");
  assert!(err.contains("api_key"), "expected missing field name in error: {err}");
}

#[test]
fn apply_trait_plugin_decodes_nested_arrays_and_objects() {
  CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = None);
  let server_entry = WasmConfigEntry {
    key: String::from("server"),
    value: WasmConfigValue::Object(vec![
      WasmConfigField { key: String::from("host"), node: 0 },
      WasmConfigField { key: String::from("port"), node: 1 },
      WasmConfigField { key: String::from("tags"), node: 4 },
      WasmConfigField { key: String::from("optional_note"), node: 5 },
    ]),
    nodes: vec![
      WasmConfigValue::String(String::from("127.0.0.1")),
      WasmConfigValue::Int(8080),
      WasmConfigValue::String(String::from("edge")),
      WasmConfigValue::String(String::from("wasm")),
      WasmConfigValue::Array(vec![2, 3]),
      WasmConfigValue::Null,
    ],
  };
  let matrix_entry = WasmConfigEntry {
    key: String::from("matrix"),
    value: WasmConfigValue::Array(vec![2, 5]),
    nodes: vec![WasmConfigValue::Int(1), WasmConfigValue::Int(2), WasmConfigValue::Array(vec![0, 1]), WasmConfigValue::Int(3), WasmConfigValue::Int(4), WasmConfigValue::Array(vec![3, 4])],
  };
  let metadata_entry = WasmConfigEntry {
    key: String::from("metadata"),
    value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("env"), node: 0 }]),
    nodes: vec![WasmConfigValue::String(String::from("prod"))],
  };
  let entries = vec![
    WasmConfigEntry { key: String::from("greeting"), value: WasmConfigValue::String(String::from("Hi")), nodes: Vec::new() },
    WasmConfigEntry { key: String::from("ratio"), value: WasmConfigValue::Float(0.75), nodes: Vec::new() },
    server_entry,
    matrix_entry,
    metadata_entry,
  ];

  let bytes = encode(&entries).expect("encode nested entries");
  __apply_trait_plugin::<ComplexPlugin>(&bytes).expect("apply nested config");

  let got = CAPTURED_COMPLEX.with(|c| c.borrow_mut().take()).expect("captured complex config");
  assert_eq!(
    got,
    ComplexPluginConfig {
      greeting: String::from("Hi"),
      ratio: 0.75,
      server: NestedServerConfig { host: String::from("127.0.0.1"), port: 8080, tags: vec![String::from("edge"), String::from("wasm")], optional_note: None },
      matrix: vec![vec![1, 2], vec![3, 4]],
      metadata: BTreeMap::from([(String::from("env"), String::from("prod"))]),
    }
  );
}

#[test]
fn apply_trait_plugin_falls_back_to_positional_struct_when_entry_decode_fails() {
  CAPTURED_POSITIONAL.with(|c| *c.borrow_mut() = None);
  let expected = PositionalConfig { id: 9001, label: String::from("positional-host"), active: true };
  let bytes = encode(&expected).expect("encode positional struct");
  __apply_trait_plugin::<PositionalPlugin>(&bytes).expect("positional fallback should succeed");

  let got = CAPTURED_POSITIONAL.with(|c| c.borrow_mut().take()).expect("captured positional config");
  assert_eq!(got, expected);
}

#[test]
fn decode_config_entries_rejects_invalid_types_oob_nodes_and_excessive_depth() {
  // Type mismatch: string where u32 is expected.
  let bad_type = vec![WasmConfigEntry { key: String::from("retries"), value: WasmConfigValue::String(String::from("not-a-number")), nodes: Vec::new() }];
  assert!(matches!(decode_config_entries::<DefaultPluginConfig>(&bad_type), Err(GuestError::ConfigDecode(_))));
  let apply_err = __apply_trait_plugin::<DefaultPlugin>(&encode(&bad_type).unwrap()).unwrap_err();
  assert!(apply_err.contains("config decode failed"), "unexpected apply error: {apply_err}");

  // Out-of-bounds array node index.
  let oob_array = vec![WasmConfigEntry { key: String::from("matrix"), value: WasmConfigValue::Array(vec![99]), nodes: Vec::new() }];
  let err = decode_config_entries::<BTreeMap<String, Vec<i64>>>(&oob_array).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")));

  // Out-of-bounds object field node index.
  let oob_object = vec![WasmConfigEntry {
    key: String::from("metadata"),
    value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("env"), node: 4 }]),
    nodes: vec![WasmConfigValue::String(String::from("only-node-0"))],
  }];
  let err = decode_config_entries::<BTreeMap<String, BTreeMap<String, String>>>(&oob_object).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")));

  // Cyclic node reference is rejected immediately by the per-entry visited-node bitset.
  #[derive(Debug, Deserialize)]
  struct RecursiveList(#[allow(dead_code)] Vec<RecursiveList>);
  let cyclic = vec![WasmConfigEntry { key: String::from("loop"), value: WasmConfigValue::Array(vec![0]), nodes: vec![WasmConfigValue::Array(vec![0])] }];
  let err = decode_config_entries::<BTreeMap<String, RecursiveList>>(&cyclic).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("already visited")), "expected visited-node cycle error, got {err:?}");

  // Non-empty entries rejected for unit type ().
  let non_empty = vec![WasmConfigEntry { key: String::from("extra"), value: WasmConfigValue::Bool(true), nodes: Vec::new() }];
  assert!(matches!(decode_config_entries::<()>(&non_empty), Err(GuestError::ConfigDecode(_))));
}

#[test]
fn apply_trait_plugin_decodes_falsy_positional_single_field_configs_and_defaults() {
  fn default_true() -> bool {
    true
  }
  fn default_num() -> u32 {
    42
  }
  fn default_str() -> String {
    String::from("non-empty")
  }
  fn default_opt() -> Option<String> {
    Some(String::from("present"))
  }
  fn default_vec() -> Vec<u32> {
    vec![1, 2, 3]
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqBool {
    flag: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct DefBool {
    #[serde(default = "default_true")]
    flag: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqU32 {
    count: u32,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct DefU32 {
    #[serde(default = "default_num")]
    count: u32,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqStr {
    text: String,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct DefStr {
    #[serde(default = "default_str")]
    text: String,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqOpt {
    opt: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct DefOpt {
    #[serde(default = "default_opt")]
    opt: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqVec {
    items: Vec<u32>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct DefVec {
    #[serde(default = "default_vec")]
    items: Vec<u32>,
  }

  macro_rules! check_falsy {
    ($ty:ty, $val:expr) => {{
      std::thread_local! {
        static OUT: RefCell<Option<$ty>> = const { RefCell::new(None) };
      }
      struct P;
      impl CordisPlugin for P {
        type Config = $ty;
        fn apply(config: Self::Config) -> Result<(), String> {
          OUT.with(|c| *c.borrow_mut() = Some(config));
          Ok(())
        }
      }
      let expected: $ty = $val;
      let bytes = encode(&expected).expect("encode falsy positional");
      assert_eq!(bytes, [0x00], "expected [0x00] collision payload for {}", core::any::type_name::<$ty>());
      __apply_trait_plugin::<P>(&bytes).expect("apply falsy positional payload");
      let got = OUT.with(|c| c.borrow_mut().take()).expect("captured");
      assert_eq!(got, expected);
    }};
  }

  check_falsy!(ReqBool, ReqBool { flag: false });
  check_falsy!(DefBool, DefBool { flag: false });
  check_falsy!(ReqU32, ReqU32 { count: 0 });
  check_falsy!(DefU32, DefU32 { count: 0 });
  check_falsy!(ReqStr, ReqStr { text: String::new() });
  check_falsy!(DefStr, DefStr { text: String::new() });
  check_falsy!(ReqOpt, ReqOpt { opt: None });
  check_falsy!(DefOpt, DefOpt { opt: None });
  check_falsy!(ReqVec, ReqVec { items: Vec::new() });
  check_falsy!(DefVec, DefVec { items: Vec::new() });

  // Legacy [0x00] empty Vec<WasmConfigEntry> still works for () and multi-field #[serde(default)] structs.
  CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
  __apply_trait_plugin::<UnitPlugin>(&[0x00]).expect("[0x00] should still decode unit ()");
  assert!(CAPTURED_UNIT.with(|c| *c.borrow()));

  CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
  __apply_trait_plugin::<DefaultPlugin>(&[0x00]).expect("[0x00] should fall back to defaults for multi-field struct");
  let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured default");
  assert_eq!(got, DefaultPluginConfig { greeting: String::from("Hello"), retries: 3, enabled: false });

  // Empty &[] still works for () and #[serde(default)] structs.
  CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
  __apply_trait_plugin::<UnitPlugin>(&[]).expect("&[] should decode unit ()");
  assert!(CAPTURED_UNIT.with(|c| *c.borrow()));
}
