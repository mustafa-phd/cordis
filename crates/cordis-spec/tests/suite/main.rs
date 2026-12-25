macro_rules! cfg_val {
  (null) => {
    cordis_spec::value::ConfigValue::Null
  };
  ([$($elem:tt)*]) => {
    cordis_spec::value::ConfigValue::Array(cfg_val!(@arr [] $($elem)*))
  };
  ({ $($body:tt)* }) => {
    cordis_spec::value::ConfigValue::object(cfg_val!(@obj [] $($body)*))
  };
  ($val:expr) => {
    cordis_spec::value::ConfigValue::from($val)
  };

  (@arr [$($acc:expr,)*]) => { vec![$($acc),*] };
  (@arr [$($acc:expr,)*] null $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!(null),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] [$($inner:tt)*] $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!([$($inner)*]),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!({ $($inner)* }),] $($($rest)*)?)
  };
  (@arr [$($acc:expr,)*] $e:expr $(, $($rest:tt)*)?) => {
    cfg_val!(@arr [$($acc,)* cfg_val!($e),] $($($rest)*)?)
  };

  (@obj [$($acc:expr,)*]) => { vec![$($acc),*] };
  (@obj [$($acc:expr,)*] $k:expr => null $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!(null)),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => [$($inner:tt)*] $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!([$($inner)*])),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => { $($inner:tt)* } $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!({ $($inner)* })),] $($($rest)*)?)
  };
  (@obj [$($acc:expr,)*] $k:expr => $v:expr $(, $($rest:tt)*)?) => {
    cfg_val!(@obj [$($acc,)* (String::from($k), cfg_val!($v)),] $($($rest)*)?)
  };
}

mod schema;
mod value;
