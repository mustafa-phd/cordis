//! WASI structured logging (`wasi:logging/logging@0.1.0-draft`) wrapper.
use core::fmt;

macro_rules! define_levels {
  ($($variant:ident => $fn_name:ident, $label:literal;)*) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Level { $($variant),* }
    impl Level { pub const fn as_str(self) -> &'static str { match self { $(Self::$variant => $label,)* } } }
    impl fmt::Display for Level { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
    pub fn log(level: Level, context: &str, message: &str) {
      use super::wit::wasi::logging::logging as wit_log;
      wit_log::log(match level { $(Level::$variant => wit_log::Level::$variant,)* }, context, message);
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
    pub fn log(_level: Level, _context: &str, _message: &str) {}
    $(pub fn $fn_name(context: &str, message: &str) { log(Level::$variant, context, message); })*
  };
}

define_levels! { Trace => trace, "trace"; Debug => debug, "debug"; Info => info, "info"; Warn => warn, "warn"; Error => error, "error"; Critical => critical, "critical"; }

pub fn log_fmt(level: Level, context: &str, args: fmt::Arguments<'_>) {
  match args.as_str() {
    Some(msg) => log(level, context, msg),
    None => log(level, context, &alloc::fmt::format(args)),
  }
}

#[macro_export]
macro_rules! wasi_log {
  (@level trace) => { $crate::wasi_cloud::logging::Level::Trace };
  (@level debug) => { $crate::wasi_cloud::logging::Level::Debug };
  (@level info) => { $crate::wasi_cloud::logging::Level::Info };
  (@level warn) => { $crate::wasi_cloud::logging::Level::Warn };
  (@level error) => { $crate::wasi_cloud::logging::Level::Error };
  (@level critical) => { $crate::wasi_cloud::logging::Level::Critical };
  (@level $level:expr) => { $level };
  ($level:tt, $ctx:expr, $($arg:tt)+) => { $crate::wasi_cloud::logging::log_fmt($crate::wasi_log!(@level $level), $ctx, ::core::format_args!($($arg)+)) };
  ($level:expr, $ctx:expr, $($arg:tt)+) => { $crate::wasi_cloud::logging::log_fmt($level, $ctx, ::core::format_args!($($arg)+)) };
}
