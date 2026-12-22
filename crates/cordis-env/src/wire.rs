use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::loader::{
    EnvCoercedValue, EnvConfig, EnvError, EnvSchema, EnvValidationIssue, LoadedEnv,
    MemoryFileReader, load_env_with_config, resolve_env_files, validate_env,
};
use crate::parser::{expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseDotenvRequest {
    pub source: String,
    #[serde(default)]
    pub file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveEnvFilesRequest {
    pub config: EnvConfig,
    pub process_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandEnvRequest {
    pub entries: Vec<(String, String)>,
    pub process_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateEnvRequest {
    pub env: BTreeMap<String, String>,
    pub schema: EnvSchema,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidateEnvResponse {
    pub env: BTreeMap<String, String>,
    pub typed: BTreeMap<String, EnvCoercedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadEnvRequest {
    pub config: EnvConfig,
    pub process_env: BTreeMap<String, String>,
    /// Contents of candidate `.env` files read by the host (`std:fs`), keyed by path.
    pub files: BTreeMap<String, String>,
}

pub fn parse_dotenv_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let source: String = postcard::from_bytes(bytes)?;
    let entries = parse_dotenv(&source);
    postcard::to_allocvec(&entries)
}

pub fn parse_dotenv_with_diagnostics_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ParseDotenvRequest = postcard::from_bytes(bytes)?;
    let parsed = parse_dotenv_with_diagnostics(&req.source, req.file.as_deref());
    postcard::to_allocvec(&parsed)
}

pub fn resolve_env_files_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ResolveEnvFilesRequest = postcard::from_bytes(bytes)?;
    let files = resolve_env_files(&req.config, &req.process_env);
    postcard::to_allocvec(&files)
}

pub fn expand_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ExpandEnvRequest = postcard::from_bytes(bytes)?;
    let expanded = expand_env(&req.entries, &req.process_env);
    postcard::to_allocvec(&expanded)
}

pub fn validate_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let mut req: ValidateEnvRequest = postcard::from_bytes(bytes)?;
    let result: Result<ValidateEnvResponse, Vec<EnvValidationIssue>> =
        validate_env(&mut req.env, &req.schema).map(|typed| ValidateEnvResponse {
            env: req.env,
            typed,
        });
    postcard::to_allocvec(&result)
}

pub fn load_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: LoadEnvRequest = postcard::from_bytes(bytes)?;
    let mut reader = MemoryFileReader::new();
    for (path, content) in req.files {
        reader.insert(path, content);
    }
    let result: Result<LoadedEnv, EnvError> =
        load_env_with_config(&reader, &req.process_env, &req.config);
    postcard::to_allocvec(&result)
}

pub fn render_dotenv_example_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let schema: EnvSchema = postcard::from_bytes(bytes)?;
    let rendered = schema.render_dotenv_example();
    postcard::to_allocvec(&rendered)
}
