use std::{fmt, future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use wasmtime::component::{ComponentType, Lift, Lower};

pub const DEFAULT_MAX_SQL_CONCURRENT_QUERIES: usize = 32;
pub const DEFAULT_MAX_SQL_RESULT_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_SQL_RESULT_ROWS: usize = 10_000;
pub const DEFAULT_MAX_SQL_QUERY_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_SQL_PARAMS: usize = 256;
pub const DEFAULT_MAX_SQL_DB_NAME_BYTES: usize = 128;
pub const DEFAULT_SQL_QUERY_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_SQL_QUERY_TIMEOUT_MS: u64 = 300_000;

/// Portable scalar value passed to or returned from a `cordis:sql` query.
#[derive(Debug, Clone, PartialEq, ComponentType, Lift, Lower)]
#[component(variant)]
pub enum SqlValue {
  #[component(name = "null")]
  Null,
  #[component(name = "bool")]
  Bool(bool),
  #[component(name = "s64")]
  S64(i64),
  #[component(name = "f64")]
  F64(f64),
  #[component(name = "text")]
  Text(String),
  #[component(name = "blob")]
  Blob(Vec<u8>),
}

impl SqlValue {
  #[inline]
  pub fn encoded_byte_len(&self) -> usize {
    match self {
      Self::Null => 1,
      Self::Bool(_) => 2,
      Self::S64(_) | Self::F64(_) => 9,
      Self::Text(s) => 8usize.saturating_add(s.len()),
      Self::Blob(b) => 8usize.saturating_add(b.len()),
    }
  }
}

/// Column metadata returned as part of a [`SqlRowSet`].
#[derive(Debug, Clone, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(record)]
pub struct SqlColumn {
  pub name: String,
  #[component(name = "type-name")]
  pub type_name: String,
}

impl SqlColumn {
  #[inline]
  pub fn encoded_byte_len(&self) -> usize {
    16usize.saturating_add(self.name.len()).saturating_add(self.type_name.len())
  }
}

/// Bounded tabular result returned by a parameterized SQL query.
#[derive(Debug, Clone, Default, PartialEq, ComponentType, Lift, Lower)]
#[component(record)]
pub struct SqlRowSet {
  pub columns: Vec<SqlColumn>,
  pub rows: Vec<Vec<SqlValue>>,
}

impl SqlRowSet {
  pub fn encoded_byte_len(&self) -> usize {
    let cols = self.columns.iter().fold(0usize, |acc, c| acc.saturating_add(c.encoded_byte_len()));
    let rows = self.rows.iter().fold(0usize, |acc, row| row.iter().fold(acc.saturating_add(8), |racc, v| racc.saturating_add(v.encoded_byte_len())));
    cols.saturating_add(rows)
  }
}

/// Mutation result returned by a parameterized SQL execute statement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(record)]
pub struct SqlExecuteResult {
  #[component(name = "rows-affected")]
  pub rows_affected: u64,
  #[component(name = "last-insert-id")]
  pub last_insert_id: Option<i64>,
}

/// Error returned by [`SqlBackend`] and [`SqlStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(variant)]
pub enum SqlError {
  #[component(name = "access-denied")]
  AccessDenied(String),
  #[component(name = "invalid-query")]
  InvalidQuery(String),
  #[component(name = "timeout")]
  Timeout,
  #[component(name = "connection")]
  Connection(String),
  #[component(name = "limit-exceeded")]
  LimitExceeded(String),
  #[component(name = "other")]
  Other(String),
}

impl fmt::Display for SqlError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::AccessDenied(m) => write!(f, "sql access denied: {m}"),
      Self::InvalidQuery(m) => write!(f, "invalid sql query: {m}"),
      Self::Timeout => f.write_str("sql query timed out"),
      Self::Connection(m) => write!(f, "sql connection error: {m}"),
      Self::LimitExceeded(m) => write!(f, "sql limit exceeded: {m}"),
      Self::Other(m) => f.write_str(m),
    }
  }
}

impl std::error::Error for SqlError {}

/// Resource and timeout quotas enforced by [`SqlStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlQuotaConfig {
  pub max_concurrent_queries: usize,
  pub max_result_bytes: usize,
  pub max_result_rows: usize,
  pub max_query_bytes: usize,
  pub max_params: usize,
  pub query_timeout_ms: u64,
}

impl Default for SqlQuotaConfig {
  fn default() -> Self {
    Self {
      max_concurrent_queries: DEFAULT_MAX_SQL_CONCURRENT_QUERIES,
      max_result_bytes: DEFAULT_MAX_SQL_RESULT_BYTES,
      max_result_rows: DEFAULT_MAX_SQL_RESULT_ROWS,
      max_query_bytes: DEFAULT_MAX_SQL_QUERY_BYTES,
      max_params: DEFAULT_MAX_SQL_PARAMS,
      query_timeout_ms: DEFAULT_SQL_QUERY_TIMEOUT_MS,
    }
  }
}

macro_rules! sql_quota_builders {
  ($($fn:ident => $field:ident: $ty:ty),+ $(,)?) => {
    impl SqlQuotaConfig {
      $(pub const fn $fn(mut self, value: $ty) -> Self { self.$field = value; self })+
    }
  };
}

sql_quota_builders! {
  with_max_concurrent_queries => max_concurrent_queries: usize,
  with_max_result_bytes => max_result_bytes: usize,
  with_max_result_rows => max_result_rows: usize,
  with_max_query_bytes => max_query_bytes: usize,
  with_max_params => max_params: usize,
  with_query_timeout_ms => query_timeout_ms: u64,
}

/// Validates a logical `cordis:sql` database name (rejecting empty names, whitespace, path separators,
/// and connection-string URIs).
pub fn validate_sql_database_name(name: &str) -> Result<(), String> {
  if name.is_empty() {
    return Err("sql database name cannot be empty".to_owned());
  }
  if name.len() > DEFAULT_MAX_SQL_DB_NAME_BYTES {
    return Err(format!("sql database name ({} bytes) exceeds maximum allowed ({DEFAULT_MAX_SQL_DB_NAME_BYTES} bytes)", name.len()));
  }
  if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
    return Err(format!("invalid sql database name {name:?}: only ASCII alphanumeric, '-', '_', and '.' are allowed"));
  }
  Ok(())
}

pub type SqlFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SqlError>> + Send + 'a>>;

/// Pluggable backend trait for `cordis:sql` host capabilities.
pub trait SqlBackend: Send + Sync + 'static {
  fn open<'a>(&'a self, database: &'a str) -> SqlFuture<'a, String>;
  fn close_connection<'a>(&'a self, connection_id: &'a str) -> SqlFuture<'a, ()>;
  fn query<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet>;
  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult>;
  fn begin<'a>(&'a self, connection_id: &'a str) -> SqlFuture<'a, String>;
  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet>;
  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult>;
  fn commit<'a>(&'a self, tx_id: &'a str) -> SqlFuture<'a, ()>;
  fn rollback<'a>(&'a self, tx_id: &'a str) -> SqlFuture<'a, ()>;
}

/// Host SQL store manager enforcing concurrency limits, query/result byte caps, row limits, and timeouts.
#[derive(Clone)]
pub struct SqlStore {
  backend: Arc<dyn SqlBackend>,
  quotas: SqlQuotaConfig,
  concurrency: Arc<Semaphore>,
}

impl SqlStore {
  pub fn new(backend: Arc<dyn SqlBackend>) -> Self {
    Self::with_quotas(backend, SqlQuotaConfig::default())
  }

  pub fn with_quotas(backend: Arc<dyn SqlBackend>, quotas: SqlQuotaConfig) -> Self {
    let permits = quotas.max_concurrent_queries.max(1);
    Self { backend, quotas, concurrency: Arc::new(Semaphore::new(permits)) }
  }

  #[inline]
  pub fn quotas(&self) -> &SqlQuotaConfig {
    &self.quotas
  }

  fn effective_timeout(&self) -> Duration {
    Duration::from_millis(self.quotas.query_timeout_ms.clamp(1, DEFAULT_MAX_SQL_QUERY_TIMEOUT_MS))
  }

  fn validate_statement_with_param_bytes(&self, sql: &str, param_count: usize, param_bytes: usize) -> Result<(), SqlError> {
    if sql.trim().is_empty() {
      return Err(SqlError::InvalidQuery("sql statement cannot be empty".to_owned()));
    }
    if sql.len() > self.quotas.max_query_bytes {
      return Err(SqlError::LimitExceeded(format!("sql statement ({} bytes) exceeds maximum allowed ({} bytes)", sql.len(), self.quotas.max_query_bytes)));
    }
    if param_count > self.quotas.max_params {
      return Err(SqlError::LimitExceeded(format!("sql parameter count ({param_count}) exceeds maximum allowed ({})", self.quotas.max_params)));
    }
    if param_bytes > self.quotas.max_result_bytes {
      return Err(SqlError::LimitExceeded(format!("sql parameters ({param_bytes} bytes) exceed maximum allowed ({} bytes)", self.quotas.max_result_bytes)));
    }
    Ok(())
  }

  fn validate_statement(&self, sql: &str, params: &[SqlValue]) -> Result<(), SqlError> {
    let param_bytes = params.iter().fold(0usize, |acc, v| acc.saturating_add(v.encoded_byte_len()));
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)
  }

  fn validate_row_set(&self, row_set: &SqlRowSet) -> Result<usize, SqlError> {
    if row_set.rows.len() > self.quotas.max_result_rows {
      return Err(SqlError::LimitExceeded(format!("sql result rows ({}) exceed maximum allowed ({})", row_set.rows.len(), self.quotas.max_result_rows)));
    }
    let total_bytes = row_set.encoded_byte_len();
    if total_bytes > self.quotas.max_result_bytes {
      return Err(SqlError::LimitExceeded(format!("sql result ({total_bytes} bytes) exceeds maximum allowed ({} bytes)", self.quotas.max_result_bytes)));
    }
    Ok(total_bytes)
  }

  async fn run_guarded<T>(&self, fut: impl Future<Output = Result<T, SqlError>>) -> Result<T, SqlError> {
    tokio::time::timeout(self.effective_timeout(), async {
      let _permit = self.concurrency.acquire().await.map_err(|_| SqlError::Connection("sql store concurrency limiter closed".to_owned()))?;
      fut.await
    })
    .await
    .map_err(|_| SqlError::Timeout)?
  }

  pub async fn open(&self, database: &str) -> Result<String, SqlError> {
    validate_sql_database_name(database).map_err(SqlError::InvalidQuery)?;
    self.run_guarded(self.backend.open(database)).await
  }

  pub async fn close_connection(&self, connection_id: &str) -> Result<(), SqlError> {
    tokio::time::timeout(self.effective_timeout(), self.backend.close_connection(connection_id)).await.map_err(|_| SqlError::Timeout)?
  }

  pub(crate) async fn close_connection_without_timeout(&self, connection_id: &str) -> Result<(), SqlError> {
    self.backend.close_connection(connection_id).await
  }

  pub async fn query(&self, connection_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.validate_statement(sql, params)?;
    let rows = self.run_guarded(self.backend.query(connection_id, sql, params)).await?;
    let _ = self.validate_row_set(&rows)?;
    Ok(rows)
  }

  pub(crate) async fn query_prevalidated(&self, connection_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<(SqlRowSet, usize), SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    let rows = self.run_guarded(self.backend.query(connection_id, sql, params)).await?;
    let bytes = self.validate_row_set(&rows)?;
    Ok((rows, bytes))
  }

  pub async fn execute(&self, connection_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.validate_statement(sql, params)?;
    self.run_guarded(self.backend.execute(connection_id, sql, params)).await
  }

  pub(crate) async fn execute_prevalidated(&self, connection_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<SqlExecuteResult, SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    self.run_guarded(self.backend.execute(connection_id, sql, params)).await
  }

  pub async fn begin(&self, connection_id: &str) -> Result<String, SqlError> {
    self.run_guarded(self.backend.begin(connection_id)).await
  }

  pub async fn tx_query(&self, tx_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.validate_statement(sql, params)?;
    let rows = self.run_guarded(self.backend.tx_query(tx_id, sql, params)).await?;
    let _ = self.validate_row_set(&rows)?;
    Ok(rows)
  }

  pub(crate) async fn tx_query_prevalidated(&self, tx_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<(SqlRowSet, usize), SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    let rows = self.run_guarded(self.backend.tx_query(tx_id, sql, params)).await?;
    let bytes = self.validate_row_set(&rows)?;
    Ok((rows, bytes))
  }

  pub async fn tx_execute(&self, tx_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.validate_statement(sql, params)?;
    self.run_guarded(self.backend.tx_execute(tx_id, sql, params)).await
  }

  pub(crate) async fn tx_execute_prevalidated(&self, tx_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<SqlExecuteResult, SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    self.run_guarded(self.backend.tx_execute(tx_id, sql, params)).await
  }

  pub async fn commit(&self, tx_id: &str) -> Result<(), SqlError> {
    self.run_guarded(self.backend.commit(tx_id)).await
  }

  pub async fn rollback(&self, tx_id: &str) -> Result<(), SqlError> {
    tokio::time::timeout(self.effective_timeout(), self.backend.rollback(tx_id)).await.map_err(|_| SqlError::Timeout)?
  }

  pub(crate) async fn rollback_without_timeout(&self, tx_id: &str) -> Result<(), SqlError> {
    self.backend.rollback(tx_id).await
  }
}
