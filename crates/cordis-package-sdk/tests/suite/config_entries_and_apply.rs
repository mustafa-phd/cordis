use std::cell::RefCell;
use std::collections::BTreeMap;

use cordis_package_sdk::{__apply_trait_plugin, CordisPlugin, Deserialize, Serialize, encode};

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
fn apply_trait_plugin_decodes_canonical_postcard_structs_and_unit() {
  CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
  __apply_trait_plugin::<UnitPlugin>(&[]).expect("empty slice should decode unit ()");
  assert!(CAPTURED_UNIT.with(|c| *c.borrow()));

  let err = __apply_trait_plugin::<RequiredPlugin>(&[]).unwrap_err();
  assert!(err.contains("config decode failed"), "unexpected error: {err}");

  CAPTURED_POSITIONAL.with(|c| *c.borrow_mut() = None);
  let expected = PositionalConfig { id: 9001, label: String::from("positional-host"), active: true };
  let bytes = encode(&expected).expect("encode positional struct");
  __apply_trait_plugin::<PositionalPlugin>(&bytes).expect("canonical postcard struct should decode");
  assert_eq!(CAPTURED_POSITIONAL.with(|c| c.borrow_mut().take()).expect("captured"), expected);

  CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = None);
  let complex = ComplexPluginConfig {
    greeting: String::from("Hi"),
    ratio: 0.75,
    server: NestedServerConfig { host: String::from("127.0.0.1"), port: 8080, tags: vec![String::from("edge"), String::from("wasm")], optional_note: None },
    matrix: vec![vec![1, 2], vec![3, 4]],
    metadata: BTreeMap::from([(String::from("env"), String::from("prod"))]),
  };
  let complex_bytes = encode(&complex).expect("encode complex struct");
  __apply_trait_plugin::<ComplexPlugin>(&complex_bytes).expect("apply nested postcard config");
  assert_eq!(CAPTURED_COMPLEX.with(|c| c.borrow_mut().take()).expect("captured complex"), complex);
}

#[test]
fn apply_trait_plugin_decodes_falsy_single_field_configs() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqBool {
    flag: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqU32 {
    count: u32,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqStr {
    text: String,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqOpt {
    opt: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct ReqVec {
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
      assert_eq!(bytes, [0x00]);
      __apply_trait_plugin::<P>(&bytes).expect("apply falsy positional payload");
      assert_eq!(OUT.with(|c| c.borrow_mut().take()).expect("captured"), expected);
    }};
  }

  check_falsy!(ReqBool, ReqBool { flag: false });
  check_falsy!(ReqU32, ReqU32 { count: 0 });
  check_falsy!(ReqStr, ReqStr { text: String::new() });
  check_falsy!(ReqOpt, ReqOpt { opt: None });
  check_falsy!(ReqVec, ReqVec { items: Vec::new() });
}

#[test]
fn apply_trait_plugin_decodes_structured_wasm_config_entries_and_wire_values() {
  use cordis_package_sdk::{WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue};

  let entries = vec![
    WasmConfigEntry { key: String::from("greeting"), value: WasmConfigValue::String(String::from("Hello")), nodes: Vec::new() },
    WasmConfigEntry { key: String::from("ratio"), value: WasmConfigValue::Float(0.25), nodes: Vec::new() },
    WasmConfigEntry {
      key: String::from("server"),
      value: WasmConfigValue::Object(vec![
        WasmConfigField { key: String::from("host"), node: 0 },
        WasmConfigField { key: String::from("port"), node: 1 },
        WasmConfigField { key: String::from("tags"), node: 2 },
        WasmConfigField { key: String::from("optional_note"), node: 5 },
      ]),
      nodes: vec![
        WasmConfigValue::String(String::from("0.0.0.0")),
        WasmConfigValue::Int(3000),
        WasmConfigValue::Array(vec![3, 4]),
        WasmConfigValue::String(String::from("a")),
        WasmConfigValue::String(String::from("b")),
        WasmConfigValue::String(String::from("note")),
      ],
    },
    WasmConfigEntry {
      key: String::from("matrix"),
      value: WasmConfigValue::Array(vec![0, 3]),
      nodes: vec![WasmConfigValue::Array(vec![1, 2]), WasmConfigValue::Int(10), WasmConfigValue::Int(20), WasmConfigValue::Array(vec![4]), WasmConfigValue::Int(-5)],
    },
    WasmConfigEntry {
      key: String::from("metadata"),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("env"), node: 0 }]),
      nodes: vec![WasmConfigValue::String(String::from("staging"))],
    },
  ];

  let expected = ComplexPluginConfig {
    greeting: String::from("Hello"),
    ratio: 0.25,
    server: NestedServerConfig { host: String::from("0.0.0.0"), port: 3000, tags: vec![String::from("a"), String::from("b")], optional_note: Some(String::from("note")) },
    matrix: vec![vec![10, 20], vec![-5]],
    metadata: BTreeMap::from([(String::from("env"), String::from("staging"))]),
  };

  CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = None);
  let entry_bytes = encode(&entries).expect("encode WasmConfigEntry list");
  __apply_trait_plugin::<ComplexPlugin>(&entry_bytes).expect("structured WasmConfigEntry payload should decode into typed struct");
  assert_eq!(CAPTURED_COMPLEX.with(|c| c.borrow_mut().take()).expect("captured complex"), expected);

  let wire = WireConfigValue::Object(vec![
    (String::from("greeting"), WireConfigValue::String(String::from("Hello"))),
    (String::from("ratio"), WireConfigValue::Float(0.25)),
    (
      String::from("server"),
      WireConfigValue::Object(vec![
        (String::from("host"), WireConfigValue::String(String::from("0.0.0.0"))),
        (String::from("port"), WireConfigValue::Int(3000)),
        (String::from("tags"), WireConfigValue::Array(vec![WireConfigValue::String(String::from("a")), WireConfigValue::String(String::from("b"))])),
        (String::from("optional_note"), WireConfigValue::String(String::from("note"))),
      ]),
    ),
    (String::from("matrix"), WireConfigValue::Array(vec![WireConfigValue::Array(vec![WireConfigValue::Int(10), WireConfigValue::Int(20)]), WireConfigValue::Array(vec![WireConfigValue::Int(-5)])])),
    (String::from("metadata"), WireConfigValue::Object(vec![(String::from("env"), WireConfigValue::String(String::from("staging")))])),
  ]);

  CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = None);
  let wire_bytes = encode(&wire).expect("encode WireConfigValue");
  __apply_trait_plugin::<ComplexPlugin>(&wire_bytes).expect("WireConfigValue payload should decode into typed struct");
  assert_eq!(CAPTURED_COMPLEX.with(|c| c.borrow_mut().take()).expect("captured wire complex"), expected);
}

#[test]
fn apply_trait_plugin_decodes_empty_bytes_for_defaulted_structs_and_entry_vec() {
  use cordis_package_sdk::WasmConfigEntry;

  #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
  struct DefaultedConfig {
    #[serde(default)]
    retries: u32,
    #[serde(default)]
    label: String,
  }

  std::thread_local! {
    static CAPTURED_DEF: RefCell<Option<DefaultedConfig>> = const { RefCell::new(None) };
    static CAPTURED_ENTRIES: RefCell<Option<Vec<WasmConfigEntry>>> = const { RefCell::new(None) };
  }

  struct DefPlugin;
  impl CordisPlugin for DefPlugin {
    type Config = DefaultedConfig;
    fn apply(config: Self::Config) -> Result<(), String> {
      CAPTURED_DEF.with(|c| *c.borrow_mut() = Some(config));
      Ok(())
    }
  }

  struct EntriesPlugin;
  impl CordisPlugin for EntriesPlugin {
    type Config = Vec<WasmConfigEntry>;
    fn apply(config: Self::Config) -> Result<(), String> {
      CAPTURED_ENTRIES.with(|c| *c.borrow_mut() = Some(config));
      Ok(())
    }
  }

  __apply_trait_plugin::<DefPlugin>(&[]).expect("empty bytes should decode defaulted struct");
  assert_eq!(CAPTURED_DEF.with(|c| c.borrow_mut().take()), Some(DefaultedConfig::default()));

  __apply_trait_plugin::<EntriesPlugin>(&[]).expect("empty bytes should decode empty Vec<WasmConfigEntry>");
  assert_eq!(CAPTURED_ENTRIES.with(|c| c.borrow_mut().take()), Some(Vec::new()));
}

#[test]
fn config_entry_deserializer_rejects_excessive_depth_cycles_oob_and_overflow() {
  use cordis_package_sdk::GuestError;
  use cordis_package_sdk::config::{MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, decode_config_entries};

  #[derive(Debug, Deserialize)]
  struct NestedList {
    #[allow(dead_code)]
    root: RecursiveVal,
  }

  #[derive(Debug, Deserialize)]
  #[serde(untagged)]
  enum RecursiveVal {
    #[allow(dead_code)]
    Leaf(i64),
    #[allow(dead_code)]
    List(Vec<RecursiveVal>),
    #[allow(dead_code)]
    Map(BTreeMap<String, RecursiveVal>),
  }

  // 1. Excessive nesting depth (> MAX_CONFIG_DECODE_DEPTH) is rejected.
  let total_nodes = MAX_CONFIG_DECODE_DEPTH + 4;
  let mut nodes = Vec::with_capacity(total_nodes);
  for i in 0..(total_nodes - 1) {
    nodes.push(WasmConfigValue::Array(vec![(i + 1) as u32]));
  }
  nodes.push(WasmConfigValue::Int(1));
  let deep = vec![WasmConfigEntry { key: String::from("root"), value: WasmConfigValue::Array(vec![0]), nodes }];
  let err = decode_config_entries::<NestedList>(&deep).unwrap_err();
  assert!(matches!(err, GuestError::DepthExceeded { max } if max == MAX_CONFIG_DECODE_DEPTH), "expected DepthExceeded, got {err:?}");

  // 2. Self-referential cycle in nodes is rejected cleanly without stack overflow.
  let cyclic = vec![WasmConfigEntry {
    key: String::from("root"),
    value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("loop"), node: 0 }]),
    nodes: vec![WasmConfigValue::Object(vec![WasmConfigField { key: String::from("loop"), node: 0 }])],
  }];
  let err = decode_config_entries::<NestedList>(&cyclic).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("cyclic")), "expected cyclic error, got {err:?}");

  // 3. Out-of-bounds node index is rejected cleanly.
  let oob = vec![WasmConfigEntry { key: String::from("root"), value: WasmConfigValue::Array(vec![99]), nodes: Vec::new() }];
  let err = decode_config_entries::<NestedList>(&oob).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")), "expected oob error, got {err:?}");

  // 4. Out-of-range integer for u16 is rejected cleanly.
  #[derive(Debug, Deserialize)]
  struct PortCfg {
    #[allow(dead_code)]
    port: u16,
  }
  let overflow = vec![WasmConfigEntry { key: String::from("port"), value: WasmConfigValue::Int(70_000), nodes: Vec::new() }];
  let err = decode_config_entries::<PortCfg>(&overflow).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of range")), "expected out-of-range error, got {err:?}");
}
