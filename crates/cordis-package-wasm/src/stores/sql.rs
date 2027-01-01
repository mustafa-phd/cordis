pub use crate::wire::cloud::{DEFAULT_MAX_SQL_DB_NAME_BYTES, SqlColumn, SqlError, SqlExecuteResult, SqlRowSet, SqlValue, validate_sql_database_name};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

pub const DEFAULT_MAX_SQL_CONCURRENT_QUERIES: usize = 32;
pub const DEFAULT_MAX_SQL_RESULT_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_SQL_RESULT_ROWS: usize = 10_000;
pub const DEFAULT_MAX_SQL_QUERY_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_SQL_PARAMS: usize = 256;
pub const DEFAULT_MAX_SQL_PARAM_BYTES: usize = 1024 * 1024;
pub const DEFAULT_SQL_QUERY_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_SQL_QUERY_TIMEOUT_MS: u64 = 300_000;

/// Resource and timeout quotas enforced by [`SqlStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlQuotaConfig {
  pub max_concurrent_queries: usize,
  pub max_result_bytes: usize,
  pub max_result_rows: usize,
  pub max_query_bytes: usize,
  pub max_params: usize,
  pub max_param_bytes: usize,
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
      max_param_bytes: DEFAULT_MAX_SQL_PARAM_BYTES,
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
  with_max_param_bytes => max_param_bytes: usize,
  with_query_timeout_ms => query_timeout_ms: u64,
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
    if param_bytes > self.quotas.max_param_bytes {
      return Err(SqlError::LimitExceeded(format!("sql parameters ({param_bytes} bytes) exceed maximum allowed ({} bytes)", self.quotas.max_param_bytes)));
    }
    Ok(())
  }

  fn params_byte_len(params: &[SqlValue]) -> usize {
    params.iter().fold(0usize, |acc, v| acc.saturating_add(v.encoded_byte_len()))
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

  async fn run_with_timeout<T>(&self, fut: impl Future<Output = Result<T, SqlError>>) -> Result<T, SqlError> {
    tokio::time::timeout(self.effective_timeout(), fut).await.map_err(|_| SqlError::Timeout)?
  }

  async fn run_guarded<T>(&self, fut: impl Future<Output = Result<T, SqlError>>) -> Result<T, SqlError> {
    self
      .run_with_timeout(async {
        let _permit = self.concurrency.acquire().await.map_err(|_| SqlError::Connection("sql store concurrency limiter closed".to_owned()))?;
        fut.await
      })
      .await
  }

  async fn run_query_checked(&self, sql: &str, params: &[SqlValue], param_bytes: usize, fut: impl Future<Output = Result<SqlRowSet, SqlError>>) -> Result<(SqlRowSet, usize), SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    let rows = self.run_guarded(fut).await?;
    let bytes = self.validate_row_set(&rows)?;
    Ok((rows, bytes))
  }

  async fn run_execute_checked(&self, sql: &str, params: &[SqlValue], param_bytes: usize, fut: impl Future<Output = Result<SqlExecuteResult, SqlError>>) -> Result<SqlExecuteResult, SqlError> {
    self.validate_statement_with_param_bytes(sql, params.len(), param_bytes)?;
    self.run_guarded(fut).await
  }

  pub async fn open(&self, database: &str) -> Result<String, SqlError> {
    validate_sql_database_name(database).map_err(SqlError::InvalidQuery)?;
    self.run_guarded(self.backend.open(database)).await
  }

  pub async fn close_connection(&self, connection_id: &str) -> Result<(), SqlError> {
    self.run_with_timeout(self.backend.close_connection(connection_id)).await
  }

  pub(crate) async fn close_connection_without_timeout(&self, connection_id: &str) -> Result<(), SqlError> {
    self.backend.close_connection(connection_id).await
  }

  pub async fn query(&self, connection_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.query_prevalidated(connection_id, sql, params, Self::params_byte_len(params)).await.map(|(rows, _)| rows)
  }

  pub(crate) async fn query_prevalidated(&self, connection_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<(SqlRowSet, usize), SqlError> {
    self.run_query_checked(sql, params, param_bytes, self.backend.query(connection_id, sql, params)).await
  }

  pub async fn execute(&self, connection_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.execute_prevalidated(connection_id, sql, params, Self::params_byte_len(params)).await
  }

  pub(crate) async fn execute_prevalidated(&self, connection_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<SqlExecuteResult, SqlError> {
    self.run_execute_checked(sql, params, param_bytes, self.backend.execute(connection_id, sql, params)).await
  }

  pub async fn begin(&self, connection_id: &str) -> Result<String, SqlError> {
    self.run_guarded(self.backend.begin(connection_id)).await
  }

  pub async fn tx_query(&self, tx_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.tx_query_prevalidated(tx_id, sql, params, Self::params_byte_len(params)).await.map(|(rows, _)| rows)
  }

  pub(crate) async fn tx_query_prevalidated(&self, tx_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<(SqlRowSet, usize), SqlError> {
    self.run_query_checked(sql, params, param_bytes, self.backend.tx_query(tx_id, sql, params)).await
  }

  pub async fn tx_execute(&self, tx_id: &str, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.tx_execute_prevalidated(tx_id, sql, params, Self::params_byte_len(params)).await
  }

  pub(crate) async fn tx_execute_prevalidated(&self, tx_id: &str, sql: &str, params: &[SqlValue], param_bytes: usize) -> Result<SqlExecuteResult, SqlError> {
    self.run_execute_checked(sql, params, param_bytes, self.backend.tx_execute(tx_id, sql, params)).await
  }

  pub async fn commit(&self, tx_id: &str) -> Result<(), SqlError> {
    self.run_guarded(self.backend.commit(tx_id)).await
  }

  pub async fn rollback(&self, tx_id: &str) -> Result<(), SqlError> {
    self.run_with_timeout(self.backend.rollback(tx_id)).await
  }

  pub(crate) async fn rollback_without_timeout(&self, tx_id: &str) -> Result<(), SqlError> {
    self.backend.rollback(tx_id).await
  }
}
