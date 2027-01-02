use super::InMemorySqlBackend;
use super::parser::{ParsedSqlQuery, SqlPredicate, SqlPredicateOp};
use super::store::{SqlIndexKey, SqlOverlay, SqlRow, SqlStagedOp, SqlTable, SqlTableOverlay, SqlTableStore, SqlTableView, SqlTablesState, lookup_base_table};
use cordis_core::FastMap as FxHashMap;
use std::collections::BTreeSet;
use std::sync::Arc;

enum EqIndexLookup<'a> {
  None,
  Empty,
  Slots(&'a BTreeSet<usize>),
}

impl InMemorySqlBackend {
  pub(super) fn limit_err(msg: impl Into<String>) -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::LimitExceeded(msg.into())
  }
  pub(super) fn lock_err() -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::Connection("in-memory sql store lock poisoned".to_owned())
  }
  pub(super) fn validate_overlay_limits(&self, st: &SqlTablesState, overlay: &SqlOverlay) -> Result<usize, cordis_package_wasm::SqlError> {
    let extra_recreated_tables =
      overlay.touched.iter().filter(|((db, table_name), entry)| matches!(entry, SqlTableOverlay::Appended { .. }) && lookup_base_table(&st.tables, db, table_name).is_none()).count();
    let new_table_count = st.table_count.saturating_add_signed(overlay.table_delta).saturating_add(extra_recreated_tables);
    let new_total_rows = st.total_rows.saturating_add_signed(overlay.row_delta);
    if new_table_count > self.limits.max_tables {
      return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
    }
    if new_total_rows > self.limits.max_total_rows {
      return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
    }
    Ok(new_total_rows)
  }
  pub(super) fn apply_overlay(st: &mut SqlTablesState, overlay: SqlOverlay, new_total_rows: usize) {
    for ((db, table_name), entry) in overlay.touched {
      match entry {
        SqlTableOverlay::Appended { columns, appended_rows } => {
          let db_tables = st.tables.entry(db).or_default();
          if let Some(base_table) = db_tables.get_mut(&table_name) {
            if let Some((cols, idx)) = columns
              && base_table.columns.is_empty()
            {
              base_table.columns = cols;
              base_table.col_index = idx;
            }
            base_table.extend_rows(appended_rows);
          } else {
            let mut table = SqlTable::default();
            if let Some((cols, idx)) = columns {
              table.columns = cols;
              table.col_index = idx;
            }
            table.extend_rows(appended_rows);
            db_tables.insert(table_name, table);
            st.table_count += 1;
          }
        }
        SqlTableOverlay::Replaced(Some(table)) => {
          let db_tables = st.tables.entry(db).or_default();
          if db_tables.insert(table_name, table).is_none() {
            st.table_count += 1;
          }
        }
        SqlTableOverlay::Replaced(None) => {
          if let Some(db_tables) = st.tables.get_mut(&db)
            && db_tables.remove(&table_name).is_some()
          {
            st.table_count = st.table_count.saturating_sub(1);
          }
        }
      }
    }
    st.total_rows = new_total_rows;
    st.version = st.version.wrapping_add(1);
  }
  pub(super) fn apply_op_to_store(&self, store: &mut impl SqlTableStore, db: &str, op: &SqlStagedOp) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    let table_name = op.table();
    let exists = store.table_exists(db, table_name);
    if !exists && matches!(op, SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. }) && store.table_count() >= self.limits.max_tables {
      return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
    }
    if matches!(op, SqlStagedOp::Insert { .. }) {
      let existing_rows = if exists { store.table_row_count(db, table_name) } else { 0 };
      if existing_rows >= self.limits.max_rows_per_table {
        return Err(Self::limit_err(format!("in-memory sql table `{table_name}` row limit exceeded (max {})", self.limits.max_rows_per_table)));
      }
      if store.total_rows() >= self.limits.max_total_rows {
        return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
      }
      if exists && let Some(res) = store.try_append_row(db, table_name, op) {
        return res;
      }
    }
    match op {
      SqlStagedOp::Delete { .. } => {
        let Some(table) = store.get_table_mut(db, table_name) else {
          let empty = SqlTable::default();
          Self::validate_delete_predicates(&empty, op)?;
          return Ok(cordis_package_wasm::SqlExecuteResult::default());
        };
        let before_rows = table.row_count();
        let res = Self::apply_op(table, op, true)?;
        let removed = before_rows.saturating_sub(table.row_count());
        let remove_empty = table.is_empty() && table.columns.is_empty();
        if removed > 0 {
          store.add_rows(-(removed as isize));
        }
        if remove_empty {
          store.remove_table(db, table_name);
        }
        Ok(res)
      }
      SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. } => {
        if let Some(table) = store.get_table_mut(db, table_name) {
          let before_rows = table.row_count();
          let res = Self::apply_op(table, op, true)?;
          let added = table.row_count().saturating_sub(before_rows);
          if added > 0 {
            store.add_rows(added as isize);
          }
          Ok(res)
        } else {
          let mut table = SqlTable::default();
          let res = Self::apply_op(&mut table, op, false)?;
          let added = table.row_count();
          store.insert_table(db, table_name.to_owned(), table);
          if added > 0 {
            store.add_rows(added as isize);
          }
          Ok(res)
        }
      }
    }
  }

  fn resolve_predicates_view<'a>(view: &SqlTableView<'_>, predicates: &'a [SqlPredicate]) -> Result<Vec<(usize, &'a SqlPredicateOp)>, cordis_package_wasm::SqlError> {
    let mut resolved = Vec::with_capacity(predicates.len());
    for pred in predicates {
      resolved.push((view.resolve_col_index(&pred.col)?, &pred.op));
    }
    Ok(resolved)
  }
  fn resolve_predicates<'a>(table: &SqlTable, predicates: &'a [SqlPredicate]) -> Result<Vec<(usize, &'a SqlPredicateOp)>, cordis_package_wasm::SqlError> {
    let mut resolved = Vec::with_capacity(predicates.len());
    for pred in predicates {
      resolved.push((table.resolve_col_index(&pred.col)?, &pred.op));
    }
    Ok(resolved)
  }
  fn validate_delete_predicates(table: &SqlTable, op: &SqlStagedOp) -> Result<(), cordis_package_wasm::SqlError> {
    if let SqlStagedOp::Delete { predicates, .. } = op {
      let _ = Self::resolve_predicates(table, predicates)?;
    }
    Ok(())
  }
  fn row_matches_resolved(row: &SqlRow, resolved: &[(usize, &SqlPredicateOp)]) -> bool {
    use cordis_package_wasm::SqlValue;
    for &(idx, op) in resolved {
      let cell = row.get(idx).unwrap_or(&SqlValue::Null);
      let matched = match op {
        SqlPredicateOp::IsNull => matches!(cell, SqlValue::Null),
        SqlPredicateOp::IsNotNull => !matches!(cell, SqlValue::Null),
        SqlPredicateOp::Eq(expected) => !matches!(cell, SqlValue::Null) && !matches!(expected, SqlValue::Null) && cell == expected,
      };
      if !matched {
        return false;
      }
    }
    true
  }

  pub(super) fn build_insert_row(
    table_cols: &[String], table_col_index: &FxHashMap<String, usize>, insert_cols: Option<&[String]>, values: &[cordis_package_wasm::SqlValue],
  ) -> Result<(SqlRow, Option<Vec<String>>), cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlValue};
    match insert_cols {
      Some(cols) => {
        if table_cols.is_empty() {
          Ok((values.to_vec(), Some(cols.to_vec())))
        } else {
          let mut row = vec![SqlValue::Null; table_cols.len()];
          for (col, val) in cols.iter().zip(values.iter()) {
            let Some(&idx) = table_col_index.get(col) else {
              return Err(SqlError::InvalidQuery(format!("unknown column `{col}` in INSERT INTO")));
            };
            row[idx] = val.clone();
          }
          Ok((row, None))
        }
      }
      None => {
        if !table_cols.is_empty() && values.len() != table_cols.len() {
          return Err(SqlError::InvalidQuery(format!("INSERT INTO VALUES count ({}) does not match table column count ({})", values.len(), table_cols.len())));
        }
        Ok((values.to_vec(), None))
      }
    }
  }
  fn pick_best_eq_index<'a>(table: &'a SqlTable, resolved: &[(usize, &SqlPredicateOp)]) -> EqIndexLookup<'a> {
    let mut best: Option<&'a BTreeSet<usize>> = None;
    for &(col_idx, op) in resolved {
      if let SqlPredicateOp::Eq(val) = op {
        let Some(key) = SqlIndexKey::from_value(val) else {
          return EqIndexLookup::Empty;
        };
        let Some(slots) = table.lookup_eq_slots(col_idx, &key) else {
          return EqIndexLookup::Empty;
        };
        if best.is_none_or(|cur| slots.len() < cur.len()) {
          best = Some(slots);
        }
      }
    }
    best.map_or(EqIndexLookup::None, EqIndexLookup::Slots)
  }

  fn query_base_table(table: &SqlTable, resolved: &[(usize, &SqlPredicateOp)], out: &mut Vec<SqlRow>) {
    if resolved.is_empty() {
      out.extend(table.slots.iter().flatten().map(|r| (**r).clone()));
      return;
    }
    match Self::pick_best_eq_index(table, resolved) {
      EqIndexLookup::Empty => {}
      EqIndexLookup::Slots(candidates) => {
        for &slot in candidates {
          if let Some(Some(row)) = table.slots.get(slot)
            && Self::row_matches_resolved(row, resolved)
          {
            out.push((**row).clone());
          }
        }
      }
      EqIndexLookup::None => {
        out.extend(table.slots.iter().flatten().filter(|r| Self::row_matches_resolved(r, resolved)).map(|r| (**r).clone()));
      }
    }
  }

  fn apply_op(table: &mut SqlTable, op: &SqlStagedOp, table_exists: bool) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlExecuteResult};
    match op {
      SqlStagedOp::CreateTable { table: table_name, columns, if_not_exists } => {
        let already_exists = table_exists || !table.columns.is_empty() || !table.is_empty();
        if already_exists {
          if *if_not_exists {
            return Ok(SqlExecuteResult::default());
          }
          return Err(SqlError::InvalidQuery(format!("table `{table_name}` already exists")));
        }
        if !columns.is_empty() {
          table.set_columns(columns.clone());
        }
        Ok(SqlExecuteResult::default())
      }
      SqlStagedOp::Insert { columns, values, .. } => {
        let (row, new_cols) = Self::build_insert_row(&table.columns, &table.col_index, columns.as_deref(), values)?;
        if let Some(cols) = new_cols {
          table.set_columns(cols);
        }
        table.push_row(Arc::new(row));
        Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(table.row_count() as i64) })
      }
      SqlStagedOp::Delete { predicates, .. } => {
        if predicates.is_empty() {
          let removed = table.row_count() as u64;
          table.clear_rows();
          return Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None });
        }
        // Validate and resolve all WHERE predicates before mutating rows so errors never wipe the table.
        let resolved = Self::resolve_predicates(table, predicates)?;
        let matched_slots: Vec<usize> = match Self::pick_best_eq_index(table, &resolved) {
          EqIndexLookup::Empty => return Ok(SqlExecuteResult { rows_affected: 0, last_insert_id: None }),
          EqIndexLookup::Slots(candidates) => {
            candidates.iter().copied().filter(|&slot| table.slots.get(slot).and_then(Option::as_ref).is_some_and(|row| Self::row_matches_resolved(row, &resolved))).collect()
          }
          EqIndexLookup::None => table.slots.iter().enumerate().filter_map(|(slot, opt)| opt.as_ref().filter(|row| Self::row_matches_resolved(row, &resolved)).map(|_| slot)).collect(),
        };
        let mut removed = 0u64;
        for slot in matched_slots {
          if table.delete_slot(slot) {
            removed += 1;
          }
        }
        if removed > 0 {
          table.maybe_compact();
        }
        Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None })
      }
    }
  }

  pub(super) fn execute_parsed_query<'a>(parsed: ParsedSqlQuery, lookup: impl FnOnce(&str) -> Option<SqlTableView<'a>>) -> Result<cordis_package_wasm::SqlRowSet, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlColumn, SqlRowSet};
    match parsed {
      ParsedSqlQuery::Immediate(row_set) => Ok(row_set),
      ParsedSqlQuery::SelectAll { table_name, predicates } => {
        let empty = SqlTable::default();
        let view = lookup(&table_name).unwrap_or(SqlTableView::Base(&empty));
        let resolved = Self::resolve_predicates_view(&view, &predicates)?;
        let mut rows: Vec<SqlRow> = Vec::new();
        match view {
          SqlTableView::Base(t) => Self::query_base_table(t, &resolved, &mut rows),
          SqlTableView::Appended { base, appended_rows, .. } => {
            if let Some(b) = base {
              Self::query_base_table(b, &resolved, &mut rows);
            }
            if resolved.is_empty() {
              rows.extend(appended_rows.iter().map(|r| (**r).clone()));
            } else {
              rows.extend(appended_rows.iter().filter(|r| Self::row_matches_resolved(r, &resolved)).map(|r| (**r).clone()));
            }
          }
        }
        let view_cols = view.columns();
        let col_count = rows.first().map_or(view_cols.len(), Vec::len);
        let cols = (0..col_count).map(|i| SqlColumn { name: view_cols.get(i).cloned().unwrap_or_else(|| format!("col_{i}")), type_name: "any".into() }).collect();
        Ok(SqlRowSet { columns: cols, rows })
      }
    }
  }
}
