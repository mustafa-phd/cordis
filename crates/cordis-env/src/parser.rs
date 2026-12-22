mod dotenv;
mod expand;

pub use dotenv::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, parse_dotenv,
    parse_dotenv_with_diagnostics,
};
#[doc(hidden)]
pub use expand::MAX_EXPANDED_VALUE_BYTES;
pub use expand::{MAX_EXPANSION_DEPTH, expand_env};
