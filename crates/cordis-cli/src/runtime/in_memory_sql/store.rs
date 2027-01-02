use super::InMemorySqlBackend;
use super::parser::SqlPredicate;
use cordis_core::FastMap as FxHashMap;
use std::collections::BTreeSet;
use std::sync::Arc;

pub(super) type SqlRow = Vec<cordis_package_wasm::SqlValue>;
pub(super) type SqlTableKey = (String, String);
pub(super) type SqlColumnsSchema = (Arc<Vec<String>>, Arc<FxHashMap<String, usize>>);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum SqlIndexKey {
  Bool(bool),
  S64(i64),
  F64Bits(u64),
  Text(String),
  Blob(Vec<u8>),
}

impl SqlIndexKey {
  pub(super) fn from_value(v: &cordis_package_wasm::SqlValue) -> Option<Self> {
    use cordis_package_wasm::SqlValue;
    match v {
      SqlValue::Null => None,
      SqlValue::Bool(b) => Some(Self::Bool(*b)),
      SqlValue::S64(n) => Some(Self::S64(*n)),
      SqlValue::F64(f) => (!f.is_nan()).then(|| Self::F64Bits(if *f == 0.0 { 0.0f64.to_bits() } else { f.to_bits() })),
      SqlValue::Text(s) => Some(Self::Text(s.clone())),
      SqlValue::Blob(b) => Some(Self::Blob(b.clone())),
    }
  }
}

#[derive(Clone, Default)]
pub(super) struct SqlTable {
  pub(super) slots: Vec<Option<Arc<SqlRow>>>,
  pub(super) live_count: usize,
  eq_indexes: FxHashMap<usize, FxHashMap<SqlIndexKey, BTreeSet<usize>>>,
  pub(super) columns: Arc<Vec<String>>,
  pub(super) col_index: Arc<FxHashMap<String, usize>>,
}

impl SqlTable {
  pub(super) fn row_count(&self) -> usize {
    self.live_count
  }

  pub(super) fn is_empty(&self) -> bool {
    self.live_count == 0
  }

  pub(super) fn push_row(&mut self, row: Arc<SqlRow>) {
    let slot = self.slots.len();
    for (col_idx, cell) in row.iter().enumerate() {
      if let Some(key) = SqlIndexKey::from_value(cell) {
        self.eq_indexes.entry(col_idx).or_default().entry(key).or_default().insert(slot);
      }
    }
    self.slots.push(Some(row));
    self.live_count += 1;
  }

  pub(super) fn extend_rows(&mut self, rows: impl IntoIterator<Item = Arc<SqlRow>>) {
    for row in rows {
      self.push_row(row);
    }
  }

  pub(super) fn delete_slot(&mut self, slot: usize) -> bool {
    let Some(row) = self.slots.get_mut(slot).and_then(Option::take) else {
      return false;
    };
    self.live_count = self.live_count.saturating_sub(1);
    for (col_idx, cell) in row.iter().enumerate() {
      if let Some(key) = SqlIndexKey::from_value(cell)
        && let Some(col_map) = self.eq_indexes.get_mut(&col_idx)
        && let Some(set) = col_map.get_mut(&key)
      {
        set.remove(&slot);
        if set.is_empty() {
          col_map.remove(&key);
        }
      }
    }
    true
  }

  pub(super) fn clear_rows(&mut self) {
    self.slots.clear();
    self.live_count = 0;
    self.eq_indexes.clear();
  }

  pub(super) fn maybe_compact(&mut self) {
    if self.live_count == 0 {
      self.clear_rows();
      return;
    }
    if self.slots.len() > 64 && self.live_count.saturating_mul(2) < self.slots.len() {
      let live: Vec<Arc<SqlRow>> = self.slots.drain(..).flatten().collect();
      self.live_count = 0;
      self.eq_indexes.clear();
      self.extend_rows(live);
    }
  }

  pub(super) fn lookup_eq_slots(&self, col_idx: usize, key: &SqlIndexKey) -> Option<&BTreeSet<usize>> {
    self.eq_indexes.get(&col_idx).and_then(|m| m.get(key))
  }

  pub(super) fn set_columns(&mut self, columns: Vec<String>) {
    let mut index = FxHashMap::with_capacity_and_hasher(columns.len(), Default::default());
    for (idx, col) in columns.iter().enumerate() {
      index.insert(col.clone(), idx);
    }
    self.columns = Arc::new(columns);
    self.col_index = Arc::new(index);
  }

  fn resolve_col_index_parts(columns: &[String], col_index: &FxHashMap<String, usize>, col: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    if let Some(&idx) = col_index.get(col) {
      return Ok(idx);
    }
    if let Some(idx) = col.strip_prefix("col_").and_then(|n| n.parse::<usize>().ok()) {
      return Ok(idx);
    }
    if columns.is_empty() && col == "id" {
      return Ok(0);
    }
    Err(cordis_package_wasm::SqlError::InvalidQuery(format!("unknown column `{col}` in WHERE clause")))
  }

  pub(super) fn resolve_col_index(&self, col: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    Self::resolve_col_index_parts(&self.columns, &self.col_index, col)
  }
}

pub(super) type SqlTablesMap = FxHashMap<String, FxHashMap<String, SqlTable>>;

pub(super) fn lookup_base_table<'a>(tables: &'a SqlTablesMap, db: &str, table: &str) -> Option<&'a SqlTable> {
  tables.get(db).and_then(|db_tables| db_tables.get(table))
}

pub(super) enum SqlTableView<'a> {
  Base(&'a SqlTable),
  Appended { base: Option<&'a SqlTable>, columns: Option<&'a SqlColumnsSchema>, appended_rows: &'a [Arc<SqlRow>] },
}

impl<'a> SqlTableView<'a> {
  pub(super) fn columns(&self) -> &'a [String] {
    match self {
      Self::Base(t) => &t.columns,
      Self::Appended { base, columns, .. } => columns.map_or_else(|| base.map_or(&[][..], |b| b.columns.as_slice()), |(c, _)| c.as_slice()),
    }
  }
  fn col_index(&self) -> Option<&'a FxHashMap<String, usize>> {
    match self {
      Self::Base(t) => Some(&t.col_index),
      Self::Appended { base, columns, .. } => columns.map(|(_, idx)| idx.as_ref()).or_else(|| base.map(|b| b.col_index.as_ref())),
    }
  }
  pub(super) fn row_count(&self) -> usize {
    match self {
      Self::Base(t) => t.row_count(),
      Self::Appended { base, appended_rows, .. } => base.map_or(0, SqlTable::row_count) + appended_rows.len(),
    }
  }
  pub(super) fn resolve_col_index(&self, col: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    match self.col_index() {
      Some(idx) => SqlTable::resolve_col_index_parts(self.columns(), idx, col),
      None => {
        let empty = FxHashMap::default();
        SqlTable::resolve_col_index_parts(self.columns(), &empty, col)
      }
    }
  }
}

#[derive(Clone)]
pub(super) enum SqlStagedOp {
  CreateTable { table: String, columns: Vec<String>, if_not_exists: bool },
  Insert { table: String, columns: Option<Vec<String>>, values: SqlRow },
  Delete { table: String, predicates: Vec<SqlPredicate> },
}

impl SqlStagedOp {
  pub(super) fn table(&self) -> &str {
    match self {
      Self::CreateTable { table, .. } | Self::Insert { table, .. } | Self::Delete { table, .. } => table.as_str(),
    }
  }
}

pub(super) enum SqlTableOverlay {
  Appended { columns: Option<SqlColumnsSchema>, appended_rows: Vec<Arc<SqlRow>> },
  Replaced(Option<SqlTable>),
}

#[derive(Default)]
pub(super) struct SqlOverlay {
  pub(super) touched: FxHashMap<SqlTableKey, SqlTableOverlay>,
  pub(super) op_count: usize,
  pub(super) table_delta: isize,
  pub(super) row_delta: isize,
}

impl SqlOverlay {
  pub(super) fn get_view<'a>(&'a self, base: &'a SqlTablesMap, db: &str, table: &str) -> Option<SqlTableView<'a>> {
    if !self.touched.is_empty()
      && let Some(entry) = self.touched.get(&(db.to_owned(), table.to_owned()))
    {
      return match entry {
        SqlTableOverlay::Replaced(opt) => opt.as_ref().map(SqlTableView::Base),
        SqlTableOverlay::Appended { columns, appended_rows } => {
          Some(SqlTableView::Appended { base: lookup_base_table(base, db, table), columns: columns.as_ref(), appended_rows: appended_rows.as_slice() })
        }
      };
    }
    lookup_base_table(base, db, table).map(SqlTableView::Base)
  }
}

pub(super) struct SqlTxState {
  pub(super) conn_id: String,
  pub(super) db: String,
  pub(super) base_version: u64,
  pub(super) overlay: SqlOverlay,
  pub(super) ops: Vec<SqlStagedOp>,
}

#[derive(Default)]
pub(super) struct SqlTablesState {
  pub(super) tables: SqlTablesMap,
  pub(super) table_count: usize,
  pub(super) total_rows: usize,
  pub(super) version: u64,
}

pub(super) trait SqlTableStore {
  fn table_exists(&self, db: &str, table: &str) -> bool;
  fn table_row_count(&self, db: &str, table: &str) -> usize;
  fn table_count(&self) -> usize;
  fn total_rows(&self) -> usize;
  fn get_table_mut(&mut self, db: &str, table: &str) -> Option<&mut SqlTable>;
  fn try_append_row(&mut self, db: &str, table: &str, op: &SqlStagedOp) -> Option<Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError>> {
    let _ = (db, table, op);
    None
  }
  fn insert_table(&mut self, db: &str, table: String, value: SqlTable);
  fn remove_table(&mut self, db: &str, table: &str);
  fn add_rows(&mut self, delta: isize);
}

impl SqlTableStore for SqlTablesState {
  fn table_exists(&self, db: &str, table: &str) -> bool {
    lookup_base_table(&self.tables, db, table).is_some()
  }
  fn table_row_count(&self, db: &str, table: &str) -> usize {
    lookup_base_table(&self.tables, db, table).map_or(0, SqlTable::row_count)
  }
  fn table_count(&self) -> usize {
    self.table_count
  }
  fn total_rows(&self) -> usize {
    self.total_rows
  }
  fn get_table_mut(&mut self, db: &str, table: &str) -> Option<&mut SqlTable> {
    self.tables.get_mut(db).and_then(|db_tables| db_tables.get_mut(table))
  }
  fn insert_table(&mut self, db: &str, table: String, value: SqlTable) {
    let db_tables = self.tables.entry(db.to_owned()).or_default();
    if db_tables.insert(table, value).is_none() {
      self.table_count += 1;
    }
  }
  fn remove_table(&mut self, db: &str, table: &str) {
    if let Some(db_tables) = self.tables.get_mut(db)
      && db_tables.remove(table).is_some()
    {
      self.table_count = self.table_count.saturating_sub(1);
    }
  }
  fn add_rows(&mut self, delta: isize) {
    self.total_rows = self.total_rows.saturating_add_signed(delta);
  }
}

pub(super) struct SqlOverlayStore<'a> {
  pub(super) base: &'a SqlTablesState,
  pub(super) overlay: &'a mut SqlOverlay,
}

impl SqlTableStore for SqlOverlayStore<'_> {
  fn table_exists(&self, db: &str, table: &str) -> bool {
    self.overlay.get_view(&self.base.tables, db, table).is_some()
  }
  fn table_row_count(&self, db: &str, table: &str) -> usize {
    self.overlay.get_view(&self.base.tables, db, table).map_or(0, |v| v.row_count())
  }
  fn table_count(&self) -> usize {
    self.base.table_count.saturating_add_signed(self.overlay.table_delta)
  }
  fn total_rows(&self) -> usize {
    self.base.total_rows.saturating_add_signed(self.overlay.row_delta)
  }
  fn try_append_row(&mut self, db: &str, table: &str, op: &SqlStagedOp) -> Option<Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError>> {
    let SqlStagedOp::Insert { columns, values, .. } = op else { return None };
    let key = (db.to_owned(), table.to_owned());
    let base_table = lookup_base_table(&self.base.tables, db, table);
    if base_table.is_none() && !matches!(self.overlay.touched.get(&key), Some(SqlTableOverlay::Appended { .. })) {
      return None;
    }
    let entry = self.overlay.touched.entry(key).or_insert_with(|| SqlTableOverlay::Appended { columns: None, appended_rows: Vec::new() });
    let SqlTableOverlay::Appended { columns: ov_cols, appended_rows } = entry else {
      return None;
    };
    let empty_idx = FxHashMap::default();
    let (eff_cols, eff_idx) = match ov_cols.as_ref() {
      Some((c, idx)) => (c.as_slice(), idx.as_ref()),
      None => match base_table {
        Some(b) => (b.columns.as_slice(), b.col_index.as_ref()),
        None => (&[][..], &empty_idx),
      },
    };
    let row = match InMemorySqlBackend::build_insert_row(eff_cols, eff_idx, columns.as_deref(), values) {
      Ok((row, new_cols)) => {
        if let Some(cols) = new_cols {
          let mut index = FxHashMap::with_capacity_and_hasher(cols.len(), Default::default());
          for (i, c) in cols.iter().enumerate() {
            index.insert(c.clone(), i);
          }
          *ov_cols = Some((Arc::new(cols), Arc::new(index)));
        }
        row
      }
      Err(err) => return Some(Err(err)),
    };
    appended_rows.push(Arc::new(row));
    self.overlay.row_delta += 1;
    let total_rows = base_table.map_or(0, SqlTable::row_count) + appended_rows.len();
    Some(Ok(cordis_package_wasm::SqlExecuteResult { rows_affected: 1, last_insert_id: Some(total_rows as i64) }))
  }
  fn get_table_mut(&mut self, db: &str, table: &str) -> Option<&mut SqlTable> {
    let key = (db.to_owned(), table.to_owned());
    let materialize_appended = matches!(self.overlay.touched.get(&key), Some(SqlTableOverlay::Appended { .. }));
    if materialize_appended {
      let base_table = lookup_base_table(&self.base.tables, db, table);
      let Some(SqlTableOverlay::Appended { columns, appended_rows }) = self.overlay.touched.remove(&key) else {
        unreachable!();
      };
      let mut merged = base_table.cloned().unwrap_or_default();
      if base_table.is_none() {
        self.overlay.table_delta += 1;
      }
      if let Some((cols, idx)) = columns {
        merged.columns = cols;
        merged.col_index = idx;
      }
      merged.extend_rows(appended_rows);
      self.overlay.touched.insert(key.clone(), SqlTableOverlay::Replaced(Some(merged)));
    } else if !self.overlay.touched.contains_key(&key) {
      let base_table = lookup_base_table(&self.base.tables, db, table)?;
      self.overlay.touched.insert(key.clone(), SqlTableOverlay::Replaced(Some(base_table.clone())));
    }
    match self.overlay.touched.get_mut(&key) {
      Some(SqlTableOverlay::Replaced(Some(t))) => Some(t),
      _ => None,
    }
  }
  fn insert_table(&mut self, db: &str, table: String, value: SqlTable) {
    self.overlay.touched.insert((db.to_owned(), table), SqlTableOverlay::Replaced(Some(value)));
    self.overlay.table_delta += 1;
  }
  fn remove_table(&mut self, db: &str, table: &str) {
    self.overlay.touched.insert((db.to_owned(), table.to_owned()), SqlTableOverlay::Replaced(None));
    self.overlay.table_delta -= 1;
  }
  fn add_rows(&mut self, delta: isize) {
    self.overlay.row_delta += delta;
  }
}
