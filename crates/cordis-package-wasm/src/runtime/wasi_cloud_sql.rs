use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::{check_payload_len, drop_cloud_resource, lift_bounded_str, push_cloud_resource, sql_wit},
};
use crate::stores::{SqlColumn, SqlError, SqlExecuteResult, SqlRowSet, SqlStore, SqlValue, validate_sql_database_name};
use wasmtime::component::{Linker, Resource, ResourceType, WasmStr};

const HOST_HEAP_BUDGET_ERR: &str = "cordis:sql host heap budget exceeded";
const NO_STORE_ERR: &str = "sql store is not attached";

type WitSqlErr = sql_wit::store::Error;
type WitSqlValue = sql_wit::store::SqlValue;
type WitColumn = sql_wit::store::Column;
type WitRowSet = sql_wit::store::RowSet;
type WitExecuteResult = sql_wit::store::ExecuteResult;

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiSqlConnection {
  connection_id: String,
  store: SqlStore,
  closed: bool,
  _reservation: HostHeapReservation,
}

impl Drop for WasiSqlConnection {
  fn drop(&mut self) {
    if self.closed {
      return;
    }
    self.closed = true;
    let store = self.store.clone();
    let conn_id = std::mem::take(&mut self.connection_id);
    let fut = async move {
      let _ = store.close_connection(&conn_id).await;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      handle.spawn(fut);
    } else {
      let _ = futures_util::FutureExt::now_or_never(fut);
    }
  }
}

#[allow(unreachable_pub)]
pub struct WasiSqlTransaction {
  tx_id: String,
  store: SqlStore,
  finished: bool,
  _reservation: HostHeapReservation,
}

impl Drop for WasiSqlTransaction {
  fn drop(&mut self) {
    if self.finished {
      return;
    }
    self.finished = true;
    let store = self.store.clone();
    let tx_id = std::mem::take(&mut self.tx_id);
    let fut = async move {
      let _ = store.rollback(&tx_id).await;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      handle.spawn(fut);
    } else {
      let _ = futures_util::FutureExt::now_or_never(fut);
    }
  }
}

fn map_sql_err(err: SqlError) -> WitSqlErr {
  match err {
    SqlError::AccessDenied(m) => WitSqlErr::AccessDenied(m),
    SqlError::InvalidQuery(m) => WitSqlErr::InvalidQuery(m),
    SqlError::Timeout => WitSqlErr::Timeout,
    SqlError::Connection(m) => WitSqlErr::Connection(m),
    SqlError::LimitExceeded(m) => WitSqlErr::LimitExceeded(m),
    SqlError::Other(m) => WitSqlErr::Other(m),
  }
}

fn from_wit_value(v: WitSqlValue) -> SqlValue {
  match v {
    WitSqlValue::Null => SqlValue::Null,
    WitSqlValue::Bool(b) => SqlValue::Bool(b),
    WitSqlValue::S64(i) => SqlValue::S64(i),
    WitSqlValue::F64(f) => SqlValue::F64(f),
    WitSqlValue::Text(s) => SqlValue::Text(s),
    WitSqlValue::Blob(b) => SqlValue::Blob(b),
  }
}

fn to_wit_value(v: SqlValue) -> WitSqlValue {
  match v {
    SqlValue::Null => WitSqlValue::Null,
    SqlValue::Bool(b) => WitSqlValue::Bool(b),
    SqlValue::S64(i) => WitSqlValue::S64(i),
    SqlValue::F64(f) => WitSqlValue::F64(f),
    SqlValue::Text(s) => WitSqlValue::Text(s),
    SqlValue::Blob(b) => WitSqlValue::Blob(b),
  }
}

fn to_wit_row_set(rs: SqlRowSet) -> WitRowSet {
  WitRowSet {
    columns: rs.columns.into_iter().map(|SqlColumn { name, type_name }| WitColumn { name, type_name }).collect(),
    rows: rs.rows.into_iter().map(|r| r.into_iter().map(to_wit_value).collect()).collect(),
  }
}

fn to_wit_exec(res: SqlExecuteResult) -> WitExecuteResult {
  WitExecuteResult { rows_affected: res.rows_affected, last_insert_id: res.last_insert_id }
}

type PreparedSqlStatement = (String, Vec<SqlValue>, HostHeapReservation);

fn prepare_statement(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, sql: &WasmStr, raw_params: Vec<WitSqlValue>) -> wasmtime::Result<Result<PreparedSqlStatement, WitSqlErr>> {
  let sql_str = match lift_bounded_str(store, sql, "sql query")? {
    Ok(s) => s,
    Err(err) => return Ok(Err(WitSqlErr::LimitExceeded(err))),
  };
  let params: Vec<SqlValue> = raw_params.into_iter().map(from_wit_value).collect();
  let total_bytes = params.iter().fold(sql_str.len(), |acc, v| acc.saturating_add(v.encoded_byte_len()));
  if let Err(err) = check_payload_len(store.data(), "sql statement", total_bytes) {
    return Ok(Err(WitSqlErr::LimitExceeded(err)));
  }
  let Some(reservation) = store.data().host_heap_budget.try_reserve(total_bytes) else {
    return Ok(Err(WitSqlErr::LimitExceeded(HOST_HEAP_BUDGET_ERR.to_owned())));
  };
  Ok(Ok((sql_str, params, reservation)))
}

fn check_and_convert_row_set(state: &WasmStoreState, rs: SqlRowSet) -> Result<WitRowSet, WitSqlErr> {
  let bytes = rs.encoded_byte_len();
  if let Err(err) = check_payload_len(state, "sql result", bytes) {
    return Err(WitSqlErr::LimitExceeded(err));
  }
  let Some(_res) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(WitSqlErr::LimitExceeded(HOST_HEAP_BUDGET_ERR.to_owned()));
  };
  Ok(to_wit_row_set(rs))
}

fn resolve_connection(state: &WasmStoreState, this: &Resource<WasiSqlConnection>) -> wasmtime::Result<Result<(String, SqlStore), WitSqlErr>> {
  let entry = state.wasi_table.get(this)?;
  if entry.closed {
    return Ok(Err(WitSqlErr::Connection("sql connection is closed".to_owned())));
  }
  let Some(sql_store) = state.sql_store.clone() else {
    return Ok(Err(WitSqlErr::Connection(NO_STORE_ERR.to_owned())));
  };
  Ok(Ok((entry.connection_id.clone(), sql_store)))
}

fn resolve_transaction(state: &WasmStoreState, this: &Resource<WasiSqlTransaction>) -> wasmtime::Result<Result<(String, SqlStore), WitSqlErr>> {
  let entry = state.wasi_table.get(this)?;
  if entry.finished {
    return Ok(Err(WitSqlErr::InvalidQuery("sql transaction is already finished".to_owned())));
  }
  let Some(sql_store) = state.sql_store.clone() else {
    return Ok(Err(WitSqlErr::Connection(NO_STORE_ERR.to_owned())));
  };
  Ok(Ok((entry.tx_id.clone(), sql_store)))
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("cordis:sql/store@0.1.0")?;
  inst.resource("connection", ResourceType::host::<WasiSqlConnection>(), drop_cloud_resource::<WasiSqlConnection>)?;
  inst.resource("transaction", ResourceType::host::<WasiSqlTransaction>(), drop_cloud_resource::<WasiSqlTransaction>)?;

  inst.func_wrap_async("open", |mut store, (database,): (WasmStr,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.open", WitSqlErr::Other);
    let db_name = try_res_async!(try_trap_async!(lift_bounded_str(&store, &database, "sql database")).map_err(WitSqlErr::InvalidQuery));
    try_res_async!(validate_sql_database_name(&db_name).map_err(WitSqlErr::InvalidQuery));
    try_res_async!(store.data().caller_context.check_sql_database(&db_name).map_err(WitSqlErr::AccessDenied));
    let Some(sql_store) = store.data().sql_store.clone() else {
      ready_ret!(Ok((Err(WitSqlErr::Connection(NO_STORE_ERR.to_owned())),)));
    };
    Box::new(async move {
      let conn_id = match sql_store.open(&db_name).await {
        Ok(id) => id,
        Err(err) => return Ok((Err(map_sql_err(err)),)),
      };
      let bytes = conn_id.len().saturating_add(64);
      match push_cloud_resource(store.data_mut(), bytes, HOST_HEAP_BUDGET_ERR, |res| WasiSqlConnection { connection_id: conn_id.clone(), store: sql_store.clone(), closed: false, _reservation: res }) {
        Ok(handle) => Ok((Ok(handle),)),
        Err(err) => {
          let _ = sql_store.close_connection(&conn_id).await;
          Ok((Err(WitSqlErr::LimitExceeded(err)),))
        }
      }
    })
  })?;

  inst.func_wrap_async("[method]connection.query", |mut store, (this, sql, params): (Resource<WasiSqlConnection>, WasmStr, Vec<WitSqlValue>)| {
    charge_async!(store, "cordis:sql/store@0.1.0.connection.query", WitSqlErr::Other);
    let (sql_str, params, _req_res) = try_res_async!(try_trap_async!(prepare_statement(&store, &sql, params)));
    let (conn_id, sql_store) = try_res_async!(try_trap_async!(resolve_connection(store.data(), &this)));
    Box::new(async move {
      let rs = match sql_store.query(&conn_id, &sql_str, &params).await {
        Ok(rs) => rs,
        Err(err) => return Ok((Err(map_sql_err(err)),)),
      };
      Ok((check_and_convert_row_set(store.data(), rs),))
    })
  })?;

  inst.func_wrap_async("[method]connection.execute", |mut store, (this, sql, params): (Resource<WasiSqlConnection>, WasmStr, Vec<WitSqlValue>)| {
    charge_async!(store, "cordis:sql/store@0.1.0.connection.execute", WitSqlErr::Other);
    let (sql_str, params, _req_res) = try_res_async!(try_trap_async!(prepare_statement(&store, &sql, params)));
    let (conn_id, sql_store) = try_res_async!(try_trap_async!(resolve_connection(store.data(), &this)));
    Box::new(async move { Ok((sql_store.execute(&conn_id, &sql_str, &params).await.map(to_wit_exec).map_err(map_sql_err),)) })
  })?;

  inst.func_wrap_async("[method]connection.begin", |mut store, (this,): (Resource<WasiSqlConnection>,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.connection.begin", WitSqlErr::Other);
    let (conn_id, sql_store) = try_res_async!(try_trap_async!(resolve_connection(store.data(), &this)));
    Box::new(async move {
      let tx_id = match sql_store.begin(&conn_id).await {
        Ok(id) => id,
        Err(err) => return Ok((Err(map_sql_err(err)),)),
      };
      let bytes = tx_id.len().saturating_add(64);
      match push_cloud_resource(store.data_mut(), bytes, HOST_HEAP_BUDGET_ERR, |res| WasiSqlTransaction { tx_id: tx_id.clone(), store: sql_store.clone(), finished: false, _reservation: res }) {
        Ok(handle) => Ok((Ok(handle),)),
        Err(err) => {
          let _ = sql_store.rollback(&tx_id).await;
          Ok((Err(WitSqlErr::LimitExceeded(err)),))
        }
      }
    })
  })?;

  inst.func_wrap_async("[method]transaction.query", |mut store, (this, sql, params): (Resource<WasiSqlTransaction>, WasmStr, Vec<WitSqlValue>)| {
    charge_async!(store, "cordis:sql/store@0.1.0.transaction.query", WitSqlErr::Other);
    let (sql_str, params, _req_res) = try_res_async!(try_trap_async!(prepare_statement(&store, &sql, params)));
    let (tx_id, sql_store) = try_res_async!(try_trap_async!(resolve_transaction(store.data(), &this)));
    Box::new(async move {
      let rs = match sql_store.tx_query(&tx_id, &sql_str, &params).await {
        Ok(rs) => rs,
        Err(err) => return Ok((Err(map_sql_err(err)),)),
      };
      Ok((check_and_convert_row_set(store.data(), rs),))
    })
  })?;

  inst.func_wrap_async("[method]transaction.execute", |mut store, (this, sql, params): (Resource<WasiSqlTransaction>, WasmStr, Vec<WitSqlValue>)| {
    charge_async!(store, "cordis:sql/store@0.1.0.transaction.execute", WitSqlErr::Other);
    let (sql_str, params, _req_res) = try_res_async!(try_trap_async!(prepare_statement(&store, &sql, params)));
    let (tx_id, sql_store) = try_res_async!(try_trap_async!(resolve_transaction(store.data(), &this)));
    Box::new(async move { Ok((sql_store.tx_execute(&tx_id, &sql_str, &params).await.map(to_wit_exec).map_err(map_sql_err),)) })
  })?;

  inst.func_wrap_async("[method]transaction.commit", |mut store, (this,): (Resource<WasiSqlTransaction>,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.transaction.commit", WitSqlErr::Other);
    let (tx_id, sql_store) = {
      let Some(sql_store) = store.data().sql_store.clone() else {
        ready_ret!(Ok((Err(WitSqlErr::Connection(NO_STORE_ERR.to_owned())),)));
      };
      let entry = try_trap_async!(store.data_mut().wasi_table.get_mut(&this));
      if entry.finished {
        ready_ret!(Ok((Err(WitSqlErr::InvalidQuery("sql transaction is already finished".to_owned())),)));
      }
      entry.finished = true;
      (entry.tx_id.clone(), sql_store)
    };
    Box::new(async move { Ok((sql_store.commit(&tx_id).await.map_err(map_sql_err),)) })
  })?;

  inst.func_wrap_async("[method]transaction.rollback", |mut store, (this,): (Resource<WasiSqlTransaction>,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.transaction.rollback", WitSqlErr::Other);
    let (tx_id, sql_store) = {
      let Some(sql_store) = store.data().sql_store.clone() else {
        ready_ret!(Ok((Err(WitSqlErr::Connection(NO_STORE_ERR.to_owned())),)));
      };
      let entry = try_trap_async!(store.data_mut().wasi_table.get_mut(&this));
      if entry.finished {
        ready_ret!(Ok((Err(WitSqlErr::InvalidQuery("sql transaction is already finished".to_owned())),)));
      }
      entry.finished = true;
      (entry.tx_id.clone(), sql_store)
    };
    Box::new(async move { Ok((sql_store.rollback(&tx_id).await.map_err(map_sql_err),)) })
  })?;

  Ok(())
}
