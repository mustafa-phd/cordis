mod dotenv;
mod expand;

#[cfg(test)]
mod tests;

pub use dotenv::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, parse_dotenv,
    parse_dotenv_with_diagnostics,
};
pub use expand::{MAX_EXPANSION_DEPTH, expand_env};
