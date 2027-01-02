use super::{
  store::{HostHeapReservation, WasmStoreState, charge_host_call},
  wasi_cloud::{check_payload_len, drop_cloud_resource, lift_bounded_str, push_cloud_resource, run_with_opt_timeout, spawn_drop_cleanup},
};
use crate::stores::{DEFAULT_MAX_SQL_PARAMS, SqlError, SqlExecuteResult, SqlRowSet, SqlStore, SqlValue, validate_sql_database_name};
use std::time::Duration;
use wasmtime::component::{ComponentType, Lift, Linker, Resource, ResourceType, WasmList, WasmStr};

const HOST_HEAP_BUDGET_ERR: &str = "cordis:sql host heap budget exceeded";
const NO_STORE_ERR: &str = "sql store is not attached";

#[derive(ComponentType, Lift)]
#[component(variant)]
enum BorrowedWitSqlValue {
  #[component(name = "null")]
  Null,
  #[component(name = "bool")]
  Bool(bool),
  #[component(name = "s64")]
  S64(i64),
  #[component(name = "f64")]
  F64(f64),
  #[component(name = "text")]
  Text(WasmStr),
  #[component(name = "blob")]
  Blob(WasmList<u8>),
}

// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiSqlConnection {
  connection_id: String,
  store: SqlStore,
  runtime: Option<tokio::runtime::Handle>,
  _reservation: HostHeapReservation,
}

impl Drop for WasiSqlConnection {
  fn drop(&mut self) {
    let store = self.store.clone();
    let conn_id = std::mem::take(&mut self.connection_id);
    let runtime = self.runtime.take();
    spawn_drop_cleanup(
      runtime,
      (store, conn_id),
      |(store, conn_id)| async move { store.close_connection(&conn_id).await },
      |(store, conn_id)| async move { store.close_connection_without_timeout(&conn_id).await },
    );
  }
}

#[allow(unreachable_pub)]
pub struct WasiSqlTransaction {
  tx_id: String,
  store: SqlStore,
  runtime: Option<tokio::runtime::Handle>,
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
    let runtime = self.runtime.take();
    spawn_drop_cleanup(runtime, (store, tx_id), |(store, tx_id)| async move { store.rollback(&tx_id).await }, |(store, tx_id)| async move { store.rollback_without_timeout(&tx_id).await });
  }
}

struct PreparedSqlStatement {
  sql: String,
  params: Vec<SqlValue>,
  param_bytes: usize,
  reservation: HostHeapReservation,
}

fn prepare_statement(store: &mut wasmtime::StoreContextMut<'_, WasmStoreState>, sql: &WasmStr, raw_params: &WasmList<BorrowedWitSqlValue>) -> wasmtime::Result<Result<PreparedSqlStatement, SqlError>> {
  let count = raw_params.len();
  let max_params = store.data().sql_store.as_ref().map_or(DEFAULT_MAX_SQL_PARAMS, |s| s.quotas().max_params);
  if count > max_params {
    return Ok(Err(SqlError::LimitExceeded(format!("sql parameter count ({count}) exceeds maximum allowed ({max_params})"))));
  }
  let (sql_str, mut reservation) = match lift_bounded_str(store, sql, "sql query")? {
    Ok(s) => s,
    Err(err) => return Ok(Err(SqlError::LimitExceeded(err))),
  };
  let mut borrowed = Vec::with_capacity(count);
  let mut param_bytes = 0usize;
  for i in 0..count {
    let Some(item) = raw_params.get(&mut *store, i) else {
      break;
    };
    let val = item?;
    let item_bytes = match &val {
      BorrowedWitSqlValue::Null => Some(1),
      BorrowedWitSqlValue::Bool(_) => Some(2),
      BorrowedWitSqlValue::S64(_) | BorrowedWitSqlValue::F64(_) => Some(9),
      BorrowedWitSqlValue::Text(s) => 8usize.checked_add(s.to_str(&*store)?.len()),
      BorrowedWitSqlValue::Blob(b) => 8usize.checked_add(b.len()),
    };
    let Some(next_param_bytes) = item_bytes.and_then(|n| param_bytes.checked_add(n)) else {
      return Ok(Err(SqlError::LimitExceeded("sql statement byte length overflow".to_owned())));
    };
    let Some(next_total_bytes) = sql_str.len().checked_add(next_param_bytes) else {
      return Ok(Err(SqlError::LimitExceeded("sql statement byte length overflow".to_owned())));
    };
    if let Err(err) = check_payload_len(store.data(), "sql statement", next_total_bytes) {
      return Ok(Err(SqlError::LimitExceeded(err)));
    }
    param_bytes = next_param_bytes;
    borrowed.push(val);
  }
  if !reservation.try_grow(param_bytes) {
    return Ok(Err(SqlError::LimitExceeded(HOST_HEAP_BUDGET_ERR.to_owned())));
  }
  let mut params = Vec::with_capacity(borrowed.len());
  for val in borrowed {
    let owned = match val {
      BorrowedWitSqlValue::Null => SqlValue::Null,
      BorrowedWitSqlValue::Bool(b) => SqlValue::Bool(b),
      BorrowedWitSqlValue::S64(i) => SqlValue::S64(i),
      BorrowedWitSqlValue::F64(f) => SqlValue::F64(f),
      BorrowedWitSqlValue::Text(s) => SqlValue::Text(s.to_str(&*store)?.into_owned()),
      BorrowedWitSqlValue::Blob(b) => SqlValue::Blob(b.as_le_slice(&*store).to_vec()),
    };
    params.push(owned);
  }
  Ok(Ok(PreparedSqlStatement { sql: sql_str, params, param_bytes, reservation }))
}

fn check_row_set(state: &WasmStoreState, rs: SqlRowSet, bytes: usize) -> Result<(SqlRowSet, HostHeapReservation), SqlError> {
  if let Err(err) = check_payload_len(state, "sql result", bytes) {
    return Err(SqlError::LimitExceeded(err));
  }
  let Some(res) = state.host_heap_budget.try_reserve(bytes) else {
    return Err(SqlError::LimitExceeded(HOST_HEAP_BUDGET_ERR.to_owned()));
  };
  Ok((rs, res))
}

fn resolve_connection(state: &WasmStoreState, this: &Resource<WasiSqlConnection>) -> wasmtime::Result<Result<(String, SqlStore), SqlError>> {
  let entry = state.wasi_table.get(this)?;
  let Some(sql_store) = state.sql_store.clone() else {
    return Ok(Err(SqlError::Connection(NO_STORE_ERR.to_owned())));
  };
  Ok(Ok((entry.connection_id.clone(), sql_store)))
}

async fn push_sql_resource_or_cleanup<T: 'static + Send, Fut: Future<Output = Result<(), SqlError>>>(
  state: &mut WasmStoreState, id_len: usize, build: impl FnOnce(Option<tokio::runtime::Handle>, HostHeapReservation) -> T, cleanup: impl FnOnce() -> Fut,
) -> Result<Resource<T>, SqlError> {
  let bytes = id_len.saturating_add(64);
  let runtime = tokio::runtime::Handle::try_current().ok();
  match push_cloud_resource(state, bytes, HOST_HEAP_BUDGET_ERR, |res| build(runtime, res)) {
    Ok(handle) => Ok(handle),
    Err(err) => {
      let _ = cleanup().await;
      Err(SqlError::LimitExceeded(err))
    }
  }
}

fn resolve_transaction(state: &WasmStoreState, this: &Resource<WasiSqlTransaction>) -> wasmtime::Result<Result<(String, SqlStore), SqlError>> {
  let entry = state.wasi_table.get(this)?;
  if entry.finished {
    return Ok(Err(SqlError::InvalidQuery("sql transaction is already finished".to_owned())));
  }
  let Some(sql_store) = state.sql_store.clone() else {
    return Ok(Err(SqlError::Connection(NO_STORE_ERR.to_owned())));
  };
  Ok(Ok((entry.tx_id.clone(), sql_store)))
}

type SqlResourceResolver<R> = fn(&WasmStoreState, &Resource<R>) -> wasmtime::Result<Result<(String, SqlStore), SqlError>>;

async fn run_sql_with_timeout<T>(timeout: Option<Duration>, fut: impl Future<Output = Result<T, SqlError>>) -> Result<T, SqlError> {
  run_with_opt_timeout(timeout, fut).await.unwrap_or(Err(SqlError::Timeout))
}

fn run_sql_op<'a, R: 'static, Raw: Send + 'static, Out: Send + 'static, Fut>(
  mut store: wasmtime::StoreContextMut<'a, WasmStoreState>, metric: &'static str, (this, sql, params): (Resource<R>, WasmStr, WasmList<BorrowedWitSqlValue>), resolve: SqlResourceResolver<R>,
  op: impl FnOnce(SqlStore, String, String, Vec<SqlValue>, usize) -> Fut + Send + 'static, map_ok: impl FnOnce(&mut WasmStoreState, Raw) -> Result<Out, SqlError> + Send + 'static,
) -> Box<dyn Future<Output = wasmtime::Result<(Result<Out, SqlError>,)>> + Send + 'a>
where
  Fut: Future<Output = Result<Raw, SqlError>> + Send + 'static,
{
  charge_async!(store, metric, SqlError::Other);
  let PreparedSqlStatement { sql: sql_str, params, param_bytes, reservation: req_res } = try_res_async!(try_trap_async!(prepare_statement(&mut store, &sql, &params)));
  let (id, sql_store) = try_res_async!(try_trap_async!(resolve(store.data(), &this)));
  let timeout = store.data().caller_context.limits.max_call_duration;
  Box::new(async move {
    let res = run_sql_with_timeout(timeout, op(sql_store, id, sql_str, params, param_bytes)).await;
    drop(req_res);
    let out = match res {
      Ok(raw) => map_ok(store.data_mut(), raw),
      Err(err) => Err(err),
    };
    Ok((out,))
  })
}

fn run_sql_query<'a, R: 'static>(
  store: wasmtime::StoreContextMut<'a, WasmStoreState>, metric: &'static str, this: Resource<R>, sql: WasmStr, params: WasmList<BorrowedWitSqlValue>, resolve: SqlResourceResolver<R>, is_tx: bool,
) -> Box<dyn Future<Output = wasmtime::Result<(Result<SqlRowSet, SqlError>,)>> + Send + 'a> {
  run_sql_op(
    store,
    metric,
    (this, sql, params),
    resolve,
    move |sql_store, id, sql_str, params, param_bytes| async move {
      if is_tx { sql_store.tx_query_prevalidated(&id, &sql_str, &params, param_bytes).await } else { sql_store.query_prevalidated(&id, &sql_str, &params, param_bytes).await }
    },
    |state, (rs, bytes)| {
      let (rs, row_res) = check_row_set(state, rs, bytes)?;
      state.retain_lowering_reservation(row_res);
      Ok(rs)
    },
  )
}

fn run_sql_execute<'a, R: 'static>(
  store: wasmtime::StoreContextMut<'a, WasmStoreState>, metric: &'static str, this: Resource<R>, sql: WasmStr, params: WasmList<BorrowedWitSqlValue>, resolve: SqlResourceResolver<R>, is_tx: bool,
) -> Box<dyn Future<Output = wasmtime::Result<(Result<SqlExecuteResult, SqlError>,)>> + Send + 'a> {
  run_sql_op(
    store,
    metric,
    (this, sql, params),
    resolve,
    move |sql_store, id, sql_str, params, param_bytes| async move {
      if is_tx { sql_store.tx_execute_prevalidated(&id, &sql_str, &params, param_bytes).await } else { sql_store.execute_prevalidated(&id, &sql_str, &params, param_bytes).await }
    },
    |_state, res| Ok(res),
  )
}

fn finish_transaction<'a>(
  mut store: wasmtime::StoreContextMut<'a, WasmStoreState>, metric: &'static str, this: Resource<WasiSqlTransaction>, commit: bool,
) -> Box<dyn Future<Output = wasmtime::Result<(Result<(), SqlError>,)>> + Send + 'a> {
  charge_async!(store, metric, SqlError::Other);
  let (tx_id, sql_store) = try_res_async!(try_trap_async!(resolve_transaction(store.data(), &this)));
  let timeout = store.data().caller_context.limits.max_call_duration;
  Box::new(async move {
    let res = run_sql_with_timeout(timeout, async { if commit { sql_store.commit(&tx_id).await } else { sql_store.rollback(&tx_id).await } }).await;
    if res.is_ok()
      && let Ok(entry) = store.data_mut().wasi_table.get_mut(&this)
    {
      entry.finished = true;
    }
    Ok((res,))
  })
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("cordis:sql/store@0.1.0")?;
  inst.resource("connection", ResourceType::host::<WasiSqlConnection>(), drop_cloud_resource::<WasiSqlConnection>)?;
  inst.resource("transaction", ResourceType::host::<WasiSqlTransaction>(), drop_cloud_resource::<WasiSqlTransaction>)?;

  inst.func_wrap_async("open", |mut store, (database,): (WasmStr,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.open", SqlError::Other);
    let (db_name, db_res) = try_res_async!(try_trap_async!(lift_bounded_str(&store, &database, "sql database")).map_err(SqlError::InvalidQuery));
    try_res_async!(validate_sql_database_name(&db_name).map_err(SqlError::InvalidQuery));
    try_res_async!(store.data().caller_context.check_sql_database(&db_name).map_err(SqlError::AccessDenied));
    let Some(sql_store) = store.data().sql_store.clone() else {
      ready_ret!(Ok((Err(SqlError::Connection(NO_STORE_ERR.to_owned())),)));
    };
    let timeout = store.data().caller_context.limits.max_call_duration;
    Box::new(async move {
      let conn_id = {
        let _db_res = db_res;
        match run_sql_with_timeout(timeout, sql_store.open(&db_name)).await {
          Ok(id) => id,
          Err(err) => return Ok((Err(err),)),
        }
      };
      let res = push_sql_resource_or_cleanup(
        store.data_mut(),
        conn_id.len(),
        |runtime, _reservation| WasiSqlConnection { connection_id: conn_id.clone(), store: sql_store.clone(), runtime, _reservation },
        || sql_store.close_connection(&conn_id),
      )
      .await;
      Ok((res,))
    })
  })?;

  inst.func_wrap_async("[method]connection.query", |store, (this, sql, params): (Resource<WasiSqlConnection>, WasmStr, WasmList<BorrowedWitSqlValue>)| {
    run_sql_query(store, "cordis:sql/store@0.1.0.connection.query", this, sql, params, resolve_connection, false)
  })?;

  inst.func_wrap_async("[method]connection.execute", |store, (this, sql, params): (Resource<WasiSqlConnection>, WasmStr, WasmList<BorrowedWitSqlValue>)| {
    run_sql_execute(store, "cordis:sql/store@0.1.0.connection.execute", this, sql, params, resolve_connection, false)
  })?;

  inst.func_wrap_async("[method]connection.begin", |mut store, (this,): (Resource<WasiSqlConnection>,)| {
    charge_async!(store, "cordis:sql/store@0.1.0.connection.begin", SqlError::Other);
    let (conn_id, sql_store) = try_res_async!(try_trap_async!(resolve_connection(store.data(), &this)));
    let timeout = store.data().caller_context.limits.max_call_duration;
    Box::new(async move {
      let tx_id = match run_sql_with_timeout(timeout, sql_store.begin(&conn_id)).await {
        Ok(id) => id,
        Err(err) => return Ok((Err(err),)),
      };
      let res = push_sql_resource_or_cleanup(
        store.data_mut(),
        tx_id.len(),
        |runtime, _reservation| WasiSqlTransaction { tx_id: tx_id.clone(), store: sql_store.clone(), runtime, finished: false, _reservation },
        || sql_store.rollback(&tx_id),
      )
      .await;
      Ok((res,))
    })
  })?;

  inst.func_wrap_async("[method]transaction.query", |store, (this, sql, params): (Resource<WasiSqlTransaction>, WasmStr, WasmList<BorrowedWitSqlValue>)| {
    run_sql_query(store, "cordis:sql/store@0.1.0.transaction.query", this, sql, params, resolve_transaction, true)
  })?;

  inst.func_wrap_async("[method]transaction.execute", |store, (this, sql, params): (Resource<WasiSqlTransaction>, WasmStr, WasmList<BorrowedWitSqlValue>)| {
    run_sql_execute(store, "cordis:sql/store@0.1.0.transaction.execute", this, sql, params, resolve_transaction, true)
  })?;

  inst.func_wrap_async("[method]transaction.commit", |store, (this,): (Resource<WasiSqlTransaction>,)| finish_transaction(store, "cordis:sql/store@0.1.0.transaction.commit", this, true))?;

  inst.func_wrap_async("[method]transaction.rollback", |store, (this,): (Resource<WasiSqlTransaction>,)| finish_transaction(store, "cordis:sql/store@0.1.0.transaction.rollback", this, false))?;

  Ok(())
}
