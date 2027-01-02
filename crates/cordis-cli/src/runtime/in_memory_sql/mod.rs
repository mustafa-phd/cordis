mod exec;
mod parser;
mod store;

use cordis_core::FastMap as FxHashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use store::{SqlOverlay, SqlOverlayStore, SqlTableView, SqlTablesState, SqlTxState, lookup_base_table};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InMemorySqlLimits {
  pub max_connections: usize,
  pub max_transactions: usize,
  pub max_tables: usize,
  pub max_rows_per_table: usize,
  pub max_total_rows: usize,
  pub max_tx_ops: usize,
}

impl Default for InMemorySqlLimits {
  fn default() -> Self {
    Self { max_connections: 64, max_transactions: 64, max_tables: 256, max_rows_per_table: 10_000, max_total_rows: 100_000, max_tx_ops: 10_000 }
  }
}

struct InMemorySqlBackend {
  state: RwLock<SqlTablesState>,
  connections: RwLock<FxHashMap<String, String>>,
  transactions: RwLock<FxHashMap<String, SqlTxState>>,
  next_id: AtomicU64,
  limits: InMemorySqlLimits,
}

impl InMemorySqlBackend {
  fn new() -> Arc<Self> {
    Self::with_limits(InMemorySqlLimits::default())
  }
  fn with_limits(limits: InMemorySqlLimits) -> Arc<Self> {
    Arc::new(Self {
      state: RwLock::new(SqlTablesState::default()),
      connections: RwLock::new(FxHashMap::default()),
      transactions: RwLock::new(FxHashMap::default()),
      next_id: AtomicU64::new(1),
      limits,
    })
  }
}

impl cordis_package_wasm::SqlBackend for InMemorySqlBackend {
  fn open<'a>(&'a self, database: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    Box::pin(async move {
      let mut conns = self.connections.write().map_err(|_| Self::lock_err())?;
      if conns.len() >= self.limits.max_connections {
        return Err(Self::limit_err(format!("in-memory sql connection limit exceeded (max {})", self.limits.max_connections)));
      }
      let id = format!("sql-conn-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      conns.insert(id.clone(), database.to_owned());
      Ok(id)
    })
  }
  fn close_connection<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    Box::pin(async move {
      self.connections.write().map_err(|_| Self::lock_err())?.remove(connection_id);
      self.transactions.write().map_err(|_| Self::lock_err())?.retain(|_, tx| tx.conn_id != connection_id);
      Ok(())
    })
  }
  fn query<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    Box::pin(async move {
      let db = self.connections.read().map_err(|_| Self::lock_err())?.get(connection_id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let parsed = Self::parse_query(sql, params)?;
      let st = self.state.read().map_err(|_| Self::lock_err())?;
      Self::execute_parsed_query(parsed, |table| lookup_base_table(&st.tables, &db, table).map(SqlTableView::Base))
    })
  }
  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    Box::pin(async move {
      let db = self.connections.read().map_err(|_| Self::lock_err())?.get(connection_id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let op = Self::parse_execute(sql, params)?;
      let mut st = self.state.write().map_err(|_| Self::lock_err())?;
      let res = self.apply_op_to_store(&mut *st, &db, &op)?;
      st.version = st.version.wrapping_add(1);
      Ok(res)
    })
  }
  fn begin<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    Box::pin(async move {
      let db = self.connections.read().map_err(|_| Self::lock_err())?.get(connection_id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let mut txs = self.transactions.write().map_err(|_| Self::lock_err())?;
      if txs.len() >= self.limits.max_transactions {
        return Err(Self::limit_err(format!("in-memory sql transaction limit exceeded (max {})", self.limits.max_transactions)));
      }
      let base_version = self.state.read().map_err(|_| Self::lock_err())?.version;
      let tx_id = format!("sql-tx-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      txs.insert(tx_id.clone(), SqlTxState { conn_id: connection_id.to_owned(), db, base_version, overlay: SqlOverlay::default(), ops: Vec::new() });
      Ok(tx_id)
    })
  }
  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    Box::pin(async move {
      let parsed = Self::parse_query(sql, params)?;
      let txs = self.transactions.read().map_err(|_| Self::lock_err())?;
      let tx = txs.get(tx_id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let st = self.state.read().map_err(|_| Self::lock_err())?;
      Self::execute_parsed_query(parsed, |table| tx.overlay.get_view(&st.tables, &tx.db, table))
    })
  }
  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    Box::pin(async move {
      let op = Self::parse_execute(sql, params)?;
      let mut txs = self.transactions.write().map_err(|_| Self::lock_err())?;
      let tx = txs.get_mut(tx_id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      if tx.overlay.op_count >= self.limits.max_tx_ops {
        return Err(Self::limit_err(format!("in-memory sql transaction operation limit exceeded (max {})", self.limits.max_tx_ops)));
      }
      let st = self.state.read().map_err(|_| Self::lock_err())?;
      let mut overlay_store = SqlOverlayStore { base: &st, overlay: &mut tx.overlay };
      let res = self.apply_op_to_store(&mut overlay_store, &tx.db, &op)?;
      tx.overlay.op_count += 1;
      tx.ops.push(op);
      Ok(res)
    })
  }
  fn commit<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    Box::pin(async move {
      let mut txs = self.transactions.write().map_err(|_| Self::lock_err())?;
      let tx = txs.remove(tx_id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let mut st = self.state.write().map_err(|_| Self::lock_err())?;
      if st.version == tx.base_version {
        let new_total_rows = self.validate_overlay_limits(&st, &tx.overlay)?;
        Self::apply_overlay(&mut st, tx.overlay, new_total_rows);
        return Ok(());
      }
      // Concurrent commit(s) occurred since `begin`: replay staged operations onto a fresh overlay
      // over the latest committed state so rows from other transactions are never overwritten or lost,
      // and any error leaves committed state untouched (atomic).
      let mut replay = SqlOverlay::default();
      {
        let mut replay_store = SqlOverlayStore { base: &st, overlay: &mut replay };
        for op in &tx.ops {
          self.apply_op_to_store(&mut replay_store, &tx.db, op)?;
        }
      }
      let new_total_rows = self.validate_overlay_limits(&st, &replay)?;
      Self::apply_overlay(&mut st, replay, new_total_rows);
      Ok(())
    })
  }
  fn rollback<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    Box::pin(async move {
      self.transactions.write().map_err(|_| Self::lock_err())?.remove(tx_id);
      Ok(())
    })
  }
}

pub(crate) fn default_sql_store() -> cordis_package_wasm::SqlStore {
  cordis_package_wasm::SqlStore::new(InMemorySqlBackend::new())
}

pub fn sql_store_with_limits(limits: InMemorySqlLimits) -> cordis_package_wasm::SqlStore {
  cordis_package_wasm::SqlStore::new(InMemorySqlBackend::with_limits(limits))
}
