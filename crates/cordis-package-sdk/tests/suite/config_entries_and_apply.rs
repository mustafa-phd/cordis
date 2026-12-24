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
