//! Portable relational SQL (`cordis:sql/store@0.1.0`) guest wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::cordis::sql::store as wit_store;
use alloc::string::String;
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use alloc::vec::Vec;
pub use cordis_package_wasm::wire::cloud::{SqlColumn, SqlError, SqlExecuteResult, SqlRowSet, SqlValue};

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-cloud")))]
fn unsup() -> SqlError {
  SqlError::Other(String::from("cordis:sql requires wasm32 with the `wasi-cloud` feature"))
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn map_err(err: wit_store::Error) -> SqlError {
  match err {
    wit_store::Error::AccessDenied(m) => SqlError::AccessDenied(m),
    wit_store::Error::InvalidQuery(m) => SqlError::InvalidQuery(m),
    wit_store::Error::Timeout => SqlError::Timeout,
    wit_store::Error::Connection(m) => SqlError::Connection(m),
    wit_store::Error::LimitExceeded(m) => SqlError::LimitExceeded(m),
    wit_store::Error::Other(m) => SqlError::Other(m),
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn to_wit_params<'a>(params: &'a [SqlValue]) -> Vec<wit_store::SqlValueParam<'a>> {
  params
    .iter()
    .map(|v| match v {
      SqlValue::Null => wit_store::SqlValueParam::Null,
      SqlValue::Bool(b) => wit_store::SqlValueParam::Bool(*b),
      SqlValue::S64(i) => wit_store::SqlValueParam::S64(*i),
      SqlValue::F64(f) => wit_store::SqlValueParam::F64(*f),
      SqlValue::Text(s) => wit_store::SqlValueParam::Text(s.as_str()),
      SqlValue::Blob(b) => wit_store::SqlValueParam::Blob(b.as_slice()),
    })
    .collect()
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn from_wit_row_set(rs: wit_store::RowSet) -> SqlRowSet {
  SqlRowSet {
    columns: rs.columns.into_iter().map(|c| SqlColumn { name: c.name, type_name: c.type_name }).collect(),
    rows: rs
      .rows
      .into_iter()
      .map(|row| {
        row
          .into_iter()
          .map(|v| match v {
            wit_store::SqlValueResult::Null => SqlValue::Null,
            wit_store::SqlValueResult::Bool(b) => SqlValue::Bool(b),
            wit_store::SqlValueResult::S64(i) => SqlValue::S64(i),
            wit_store::SqlValueResult::F64(f) => SqlValue::F64(f),
            wit_store::SqlValueResult::Text(s) => SqlValue::Text(s),
            wit_store::SqlValueResult::Blob(b) => SqlValue::Blob(b),
          })
          .collect()
      })
      .collect(),
  }
}

#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
fn from_wit_exec(res: wit_store::ExecuteResult) -> SqlExecuteResult {
  SqlExecuteResult { rows_affected: res.rows_affected, last_insert_id: res.last_insert_id }
}

pub struct Connection {
  database: String,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_store::Connection,
}

pub struct Transaction {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
  handle: wit_store::Transaction,
}

impl_named_debug!(
  Connection => "Connection", database;
  Transaction => "Transaction";
);

impl Connection {
  pub fn database(&self) -> &str {
    &self.database
  }
}

impl_wasi_fns! {
  open(database: &str) -> Result<Connection, SqlError> {
    wit_store::open(database).map(|handle| Connection { database: String::from(database), handle }).map_err(map_err)
  }
}

impl_wasi_methods! {
  Connection;
  query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.handle.query(sql, &to_wit_params(params)).map(from_wit_row_set).map_err(map_err)
  }
  execute(&self, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.handle.execute(sql, &to_wit_params(params)).map(from_wit_exec).map_err(map_err)
  }
  begin(&self) -> Result<Transaction, SqlError> {
    self.handle.begin().map(|handle| Transaction { handle }).map_err(map_err)
  }
}

impl_wasi_methods! {
  Transaction;
  query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    self.handle.query(sql, &to_wit_params(params)).map(from_wit_row_set).map_err(map_err)
  }
  execute(&self, sql: &str, params: &[SqlValue]) -> Result<SqlExecuteResult, SqlError> {
    self.handle.execute(sql, &to_wit_params(params)).map(from_wit_exec).map_err(map_err)
  }
  commit(self) -> Result<(), SqlError> {
    self.handle.commit().map_err(map_err)
  }
  rollback(self) -> Result<(), SqlError> {
    self.handle.rollback().map_err(map_err)
  }
}
