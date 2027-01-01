//! Portable relational SQL (`cordis:sql/store@0.1.0`) guest wrapper.
#[cfg(all(target_arch = "wasm32", feature = "wasi-cloud"))]
use super::wit::cordis::sql::store as wit_store;
use alloc::{format, string::String, vec::Vec};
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

/// Converts an optional parameter into a [`SqlValue`] (`None` -> [`SqlValue::Null`]).
#[inline]
pub fn opt_param<T: Into<SqlValue>>(value: Option<T>) -> SqlValue {
  value.map_or(SqlValue::Null, Into::into)
}

/// Builds a `Vec<SqlValue>` parameter list from heterogeneous values implementing `Into<SqlValue>`.
#[macro_export]
macro_rules! sql_params {
  () => { $crate::Vec::<$crate::wasi_cloud::sql::SqlValue>::new() };
  ($($val:expr),+ $(,)?) => { $crate::vec![$($crate::wasi_cloud::sql::SqlValue::from($val)),+] };
}

/// Extension helpers for inspecting [`SqlValue`] variants without manual pattern matching.
pub trait SqlValueExt {
  fn is_null(&self) -> bool;
  fn as_bool(&self) -> Option<bool>;
  fn as_i64(&self) -> Option<i64>;
  fn as_f64(&self) -> Option<f64>;
  fn as_str(&self) -> Option<&str>;
  fn as_blob(&self) -> Option<&[u8]>;
}

impl SqlValueExt for SqlValue {
  #[inline]
  fn is_null(&self) -> bool {
    matches!(self, Self::Null)
  }
  #[inline]
  fn as_bool(&self) -> Option<bool> {
    match self {
      Self::Bool(b) => Some(*b),
      _ => None,
    }
  }
  #[inline]
  fn as_i64(&self) -> Option<i64> {
    match self {
      Self::S64(i) => Some(*i),
      _ => None,
    }
  }
  #[inline]
  fn as_f64(&self) -> Option<f64> {
    match self {
      Self::F64(f) => Some(*f),
      _ => None,
    }
  }
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Text(s) => Some(s.as_str()),
      _ => None,
    }
  }
  #[inline]
  fn as_blob(&self) -> Option<&[u8]> {
    match self {
      Self::Blob(b) => Some(b.as_slice()),
      _ => None,
    }
  }
}

fn type_mismatch(expected: &str, actual: &SqlValue) -> SqlError {
  let got = match actual {
    SqlValue::Null => "null",
    SqlValue::Bool(_) => "bool",
    SqlValue::S64(_) => "s64",
    SqlValue::F64(_) => "f64",
    SqlValue::Text(_) => "text",
    SqlValue::Blob(_) => "blob",
  };
  SqlError::InvalidQuery(format!("sql column type mismatch: expected {expected}, got {got}"))
}

/// Converts a borrowed [`SqlValue`] into a typed Rust value.
pub trait FromSqlValue: Sized {
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError>;
}

impl FromSqlValue for SqlValue {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    Ok(value.clone())
  }
}

impl FromSqlValue for bool {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    value.as_bool().ok_or_else(|| type_mismatch("bool", value))
  }
}

impl FromSqlValue for i64 {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    value.as_i64().ok_or_else(|| type_mismatch("s64", value))
  }
}

impl FromSqlValue for i32 {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    let raw = value.as_i64().ok_or_else(|| type_mismatch("i32", value))?;
    Self::try_from(raw).map_err(|_| SqlError::InvalidQuery(format!("sql integer {raw} out of i32 range")))
  }
}

impl FromSqlValue for u32 {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    let raw = value.as_i64().ok_or_else(|| type_mismatch("u32", value))?;
    Self::try_from(raw).map_err(|_| SqlError::InvalidQuery(format!("sql integer {raw} out of u32 range")))
  }
}

impl FromSqlValue for f64 {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    value.as_f64().ok_or_else(|| type_mismatch("f64", value))
  }
}

impl FromSqlValue for String {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    value.as_str().map(String::from).ok_or_else(|| type_mismatch("text", value))
  }
}

impl FromSqlValue for Vec<u8> {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    value.as_blob().map(<[u8]>::to_vec).ok_or_else(|| type_mismatch("blob", value))
  }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
  #[inline]
  fn from_sql_value(value: &SqlValue) -> Result<Self, SqlError> {
    if value.is_null() { Ok(None) } else { T::from_sql_value(value).map(Some) }
  }
}

/// Identifies a column inside a [`Row`] or [`OwnedRow`] by zero-based position or column name.
pub trait ColumnIndex: Copy {
  fn resolve(self, columns: &[SqlColumn], row_len: usize) -> Result<usize, SqlError>;
}

impl ColumnIndex for usize {
  #[inline]
  fn resolve(self, _columns: &[SqlColumn], row_len: usize) -> Result<usize, SqlError> {
    if self < row_len { Ok(self) } else { Err(SqlError::InvalidQuery(format!("sql column index {self} out of bounds (row len {row_len})"))) }
  }
}

impl ColumnIndex for &str {
  #[inline]
  fn resolve(self, columns: &[SqlColumn], row_len: usize) -> Result<usize, SqlError> {
    let idx = columns.iter().position(|c| c.name == self).ok_or_else(|| SqlError::InvalidQuery(format!("sql column {self:?} not found")))?;
    if idx < row_len { Ok(idx) } else { Err(SqlError::InvalidQuery(format!("sql column {self:?} index {idx} out of bounds (row len {row_len})"))) }
  }
}

/// Borrowed view over a single row and its column metadata.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Row<'a> {
  columns: &'a [SqlColumn],
  values: &'a [SqlValue],
}

impl<'a> Row<'a> {
  #[inline]
  pub fn new(columns: &'a [SqlColumn], values: &'a [SqlValue]) -> Self {
    Self { columns, values }
  }
  #[inline]
  pub fn columns(&self) -> &'a [SqlColumn] {
    self.columns
  }
  #[inline]
  pub fn values(&self) -> &'a [SqlValue] {
    self.values
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.values.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.values.is_empty()
  }
  #[inline]
  pub fn get(&self, col: impl ColumnIndex) -> Option<&'a SqlValue> {
    col.resolve(self.columns, self.values.len()).ok().and_then(|idx| self.values.get(idx))
  }
  #[inline]
  pub fn get_value(&self, col: impl ColumnIndex) -> Result<&'a SqlValue, SqlError> {
    let idx = col.resolve(self.columns, self.values.len())?;
    self.values.get(idx).ok_or_else(|| SqlError::InvalidQuery(format!("sql column index {idx} out of bounds")))
  }
  #[inline]
  pub fn is_null(&self, col: impl ColumnIndex) -> bool {
    self.get(col).is_some_and(SqlValue::is_null)
  }
  #[inline]
  pub fn get_as<T: FromSqlValue>(&self, col: impl ColumnIndex) -> Result<T, SqlError> {
    T::from_sql_value(self.get_value(col)?)
  }
  #[inline]
  pub fn get_opt<T: FromSqlValue>(&self, col: impl ColumnIndex) -> Result<Option<T>, SqlError> {
    let val = self.get_value(col)?;
    if val.is_null() { Ok(None) } else { T::from_sql_value(val).map(Some) }
  }
  #[inline]
  pub fn get_bool(&self, col: impl ColumnIndex) -> Result<bool, SqlError> {
    self.get_as(col)
  }
  #[inline]
  pub fn get_i64(&self, col: impl ColumnIndex) -> Result<i64, SqlError> {
    self.get_as(col)
  }
  #[inline]
  pub fn get_f64(&self, col: impl ColumnIndex) -> Result<f64, SqlError> {
    self.get_as(col)
  }
  #[inline]
  pub fn get_str(&self, col: impl ColumnIndex) -> Result<&'a str, SqlError> {
    let val = self.get_value(col)?;
    val.as_str().ok_or_else(|| type_mismatch("text", val))
  }
  #[inline]
  pub fn get_blob(&self, col: impl ColumnIndex) -> Result<&'a [u8], SqlError> {
    let val = self.get_value(col)?;
    val.as_blob().ok_or_else(|| type_mismatch("blob", val))
  }
}

/// Owned single SQL row with column metadata for named and typed column access.
#[derive(Debug, Clone, PartialEq)]
pub struct OwnedRow {
  columns: Vec<SqlColumn>,
  values: Vec<SqlValue>,
}

impl OwnedRow {
  #[inline]
  pub fn new(columns: Vec<SqlColumn>, values: Vec<SqlValue>) -> Self {
    Self { columns, values }
  }
  #[inline]
  pub fn as_row(&self) -> Row<'_> {
    Row::new(&self.columns, &self.values)
  }
  #[inline]
  pub fn columns(&self) -> &[SqlColumn] {
    &self.columns
  }
  #[inline]
  pub fn values(&self) -> &[SqlValue] {
    &self.values
  }
  #[inline]
  pub fn into_values(self) -> Vec<SqlValue> {
    self.values
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.values.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.values.is_empty()
  }
  #[inline]
  pub fn get(&self, col: impl ColumnIndex) -> Option<&SqlValue> {
    self.as_row().get(col)
  }
  #[inline]
  pub fn is_null(&self, col: impl ColumnIndex) -> bool {
    self.as_row().is_null(col)
  }
  #[inline]
  pub fn get_as<T: FromSqlValue>(&self, col: impl ColumnIndex) -> Result<T, SqlError> {
    self.as_row().get_as(col)
  }
  #[inline]
  pub fn get_opt<T: FromSqlValue>(&self, col: impl ColumnIndex) -> Result<Option<T>, SqlError> {
    self.as_row().get_opt(col)
  }
  #[inline]
  pub fn get_bool(&self, col: impl ColumnIndex) -> Result<bool, SqlError> {
    self.as_row().get_bool(col)
  }
  #[inline]
  pub fn get_i64(&self, col: impl ColumnIndex) -> Result<i64, SqlError> {
    self.as_row().get_i64(col)
  }
  #[inline]
  pub fn get_f64(&self, col: impl ColumnIndex) -> Result<f64, SqlError> {
    self.as_row().get_f64(col)
  }
  #[inline]
  pub fn get_str(&self, col: impl ColumnIndex) -> Result<&str, SqlError> {
    self.as_row().get_str(col)
  }
  #[inline]
  pub fn get_blob(&self, col: impl ColumnIndex) -> Result<&[u8], SqlError> {
    self.as_row().get_blob(col)
  }
}

/// Ergonomic wrapper over [`SqlRowSet`] providing named column lookup and typed row iteration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rows {
  inner: SqlRowSet,
}

impl From<SqlRowSet> for Rows {
  #[inline]
  fn from(inner: SqlRowSet) -> Self {
    Self { inner }
  }
}

impl From<Rows> for SqlRowSet {
  #[inline]
  fn from(rows: Rows) -> Self {
    rows.inner
  }
}

impl Rows {
  #[inline]
  pub fn new(row_set: SqlRowSet) -> Self {
    Self { inner: row_set }
  }
  #[inline]
  pub fn as_row_set(&self) -> &SqlRowSet {
    &self.inner
  }
  #[inline]
  pub fn into_inner(self) -> SqlRowSet {
    self.inner
  }
  #[inline]
  pub fn columns(&self) -> &[SqlColumn] {
    &self.inner.columns
  }
  #[inline]
  pub fn column_index(&self, name: &str) -> Option<usize> {
    self.inner.columns.iter().position(|c| c.name == name)
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.inner.rows.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.inner.rows.is_empty()
  }
  #[inline]
  pub fn get(&self, index: usize) -> Option<Row<'_>> {
    self.inner.rows.get(index).map(|values| Row::new(&self.inner.columns, values))
  }
  #[inline]
  pub fn first(&self) -> Option<Row<'_>> {
    self.get(0)
  }
  #[inline]
  pub fn into_first(mut self) -> Option<OwnedRow> {
    if self.inner.rows.is_empty() { None } else { Some(OwnedRow::new(self.inner.columns, self.inner.rows.swap_remove(0))) }
  }
  #[inline]
  pub fn scalar(&self) -> Option<&SqlValue> {
    self.inner.rows.first().and_then(|r| r.first())
  }
  #[inline]
  pub fn into_scalar(mut self) -> Option<SqlValue> {
    self.inner.rows.first_mut().filter(|r| !r.is_empty()).map(|r| r.swap_remove(0))
  }
  #[inline]
  pub fn iter(&self) -> impl ExactSizeIterator<Item = Row<'_>> {
    self.inner.rows.iter().map(|values| Row::new(&self.inner.columns, values))
  }
}

/// Runs `f` inside a transaction handle, committing on `Ok` and rolling back on `Err`.
///
/// If `f` fails and `rollback` also fails, the original error from `f` is preserved.
pub fn run_transaction_with<Tx, T, E>(tx: Tx, f: impl FnOnce(&Tx) -> Result<T, E>, commit: impl FnOnce(Tx) -> Result<(), SqlError>, rollback: impl FnOnce(Tx) -> Result<(), SqlError>) -> Result<T, E>
where
  E: From<SqlError>,
{
  match f(&tx) {
    Ok(value) => {
      commit(tx).map_err(E::from)?;
      Ok(value)
    }
    Err(err) => {
      let _ = rollback(tx);
      Err(err)
    }
  }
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
  /// Opens a logical SQL database connection by name (alias for [`open`]).
  #[inline]
  pub fn open(database: impl AsRef<str>) -> Result<Self, SqlError> {
    open(database.as_ref())
  }
  pub fn database(&self) -> &str {
    &self.database
  }
  /// Executes a query and wraps the resulting [`SqlRowSet`] in [`Rows`] for named/typed column access.
  pub fn query_rows(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, SqlError> {
    self.query(sql, params).map(Rows::new)
  }
  /// Executes a query and returns the first row as an [`OwnedRow`], or `None` if empty.
  pub fn query_one(&self, sql: &str, params: &[SqlValue]) -> Result<Option<OwnedRow>, SqlError> {
    self.query_rows(sql, params).map(Rows::into_first)
  }
  /// Executes a query and returns the first column of the first row, or `None` if empty.
  pub fn query_scalar(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlValue>, SqlError> {
    self.query_rows(sql, params).map(Rows::into_scalar)
  }
  /// Begins a transaction, runs `f`, commits on `Ok`, and rolls back on `Err`.
  pub fn in_transaction<T, E>(&self, f: impl FnOnce(&Transaction) -> Result<T, E>) -> Result<T, E>
  where
    E: From<SqlError>,
  {
    let tx = self.begin().map_err(E::from)?;
    run_transaction_with(tx, f, Transaction::commit, Transaction::rollback)
  }
}

impl Transaction {
  /// Executes a query inside this transaction and wraps the result in [`Rows`].
  pub fn query_rows(&self, sql: &str, params: &[SqlValue]) -> Result<Rows, SqlError> {
    self.query(sql, params).map(Rows::new)
  }
  /// Executes a query inside this transaction and returns the first row as an [`OwnedRow`].
  pub fn query_one(&self, sql: &str, params: &[SqlValue]) -> Result<Option<OwnedRow>, SqlError> {
    self.query_rows(sql, params).map(Rows::into_first)
  }
  /// Executes a query inside this transaction and returns the first column of the first row.
  pub fn query_scalar(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlValue>, SqlError> {
    self.query_rows(sql, params).map(Rows::into_scalar)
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
