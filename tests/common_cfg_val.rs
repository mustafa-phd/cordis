#![forbid(unsafe_code)]
#![allow(dead_code, unused_macros)]

/// Concise declarative constructor for `cordis_spec::ConfigValue` literals and trees.
///
/// Supports both arrow (`{ "k" => v }`) and colon (`{ "k": v }`) object entry syntax.
macro_rules! cfg_val {
  (null) => {
    cordis_spec::value::ConfigValue::Null
  };
  (true) => {
    cordis_spec::value::ConfigValue::Bool(true)
  };
  (false) => {
    cordis_spec::value::ConfigValue::Bool(false)
  };
  ([ $($tt:tt)* ]) => {
    cordis_spec::value::ConfigValue::Array($crate::common_cfg_val::cfg_val!(@arr [] $($tt)*))
  };
  ({ $($tt:tt)* }) => {
    cordis_spec::value::ConfigValue::object($crate::common_cfg_val::cfg_val!(@obj [] $($tt)*))
  };
  ($e:expr) => {
    cordis_spec::value::ConfigValue::from($e)
  };

  (@arr [ $($acc:expr,)* ]) => { vec![ $($acc),* ] };
  (@arr [ $($acc:expr,)* ] null $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@arr [ $($acc,)* cordis_spec::value::ConfigValue::Null, ] $($($rest)*)?)
  };
  (@arr [ $($acc:expr,)* ] [ $($inner:tt)* ] $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@arr [ $($acc,)* $crate::common_cfg_val::cfg_val!([ $($inner)* ]), ] $($($rest)*)?)
  };
  (@arr [ $($acc:expr,)* ] { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@arr [ $($acc,)* $crate::common_cfg_val::cfg_val!({ $($inner)* }), ] $($($rest)*)?)
  };
  (@arr [ $($acc:expr,)* ] $e:expr $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@arr [ $($acc,)* cordis_spec::value::ConfigValue::from($e), ] $($($rest)*)?)
  };

  (@obj [ $($acc:expr,)* ]) => { vec![ $($acc),* ] };
  (@obj [ $($acc:expr,)* ] $k:literal : null $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), cordis_spec::value::ConfigValue::Null), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:literal : [ $($inner:tt)* ] $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), $crate::common_cfg_val::cfg_val!([ $($inner)* ])), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:literal : { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), $crate::common_cfg_val::cfg_val!({ $($inner)* })), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:literal : $v:expr $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), cordis_spec::value::ConfigValue::from($v)), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:expr => null $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), cordis_spec::value::ConfigValue::Null), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:expr => [ $($inner:tt)* ] $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), $crate::common_cfg_val::cfg_val!([ $($inner)* ])), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:expr => { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), $crate::common_cfg_val::cfg_val!({ $($inner)* })), ] $($($rest)*)?)
  };
  (@obj [ $($acc:expr,)* ] $k:expr => $v:expr $(, $($rest:tt)*)?) => {
    $crate::common_cfg_val::cfg_val!(@obj [ $($acc,)* (String::from($k), cordis_spec::value::ConfigValue::from($v)), ] $($($rest)*)?)
  };
}
#[allow(unused_imports)]
pub(crate) use cfg_val;

/// Defines `json_to_cv` and `cv_to_json` helpers in crates that have `serde_json` enabled.
macro_rules! define_json_helpers {
  () => {
    #[allow(dead_code)]
    pub(crate) fn json_to_cv(v: &serde_json::Value) -> cordis_spec::ConfigValue {
      use cordis_spec::ConfigValue;
      match v {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool(b) => ConfigValue::Bool(*b),
        serde_json::Value::Number(n) => n.as_i64().map_or_else(|| ConfigValue::Float(n.as_f64().unwrap_or(0.0)), ConfigValue::Int),
        serde_json::Value::String(s) => ConfigValue::String(s.clone()),
        serde_json::Value::Array(a) => ConfigValue::Array(a.iter().map(json_to_cv).collect()),
        serde_json::Value::Object(m) => ConfigValue::object(m.iter().map(|(k, val)| (k.clone(), json_to_cv(val))).collect::<Vec<_>>()),
      }
    }

    #[allow(dead_code)]
    pub(crate) fn cv_to_json(v: &cordis_spec::ConfigValue) -> serde_json::Value {
      use cordis_spec::ConfigValue;
      match v {
        ConfigValue::Null => serde_json::Value::Null,
        ConfigValue::Bool(b) => serde_json::Value::Bool(*b),
        ConfigValue::Int(i) => serde_json::Value::Number((*i).into()),
        ConfigValue::Float(f) => serde_json::Number::from_f64(*f).map_or(serde_json::Value::Null, serde_json::Value::Number),
        ConfigValue::String(s) => serde_json::Value::String(s.clone()),
        ConfigValue::Array(a) => serde_json::Value::Array(a.iter().map(cv_to_json).collect()),
        ConfigValue::Object(m) => serde_json::Value::Object(m.iter().map(|(k, val)| (k.clone(), cv_to_json(val))).collect()),
      }
    }
  };
}
#[allow(unused_imports)]
pub(crate) use define_json_helpers;
