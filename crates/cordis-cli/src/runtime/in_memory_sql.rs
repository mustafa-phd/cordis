use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type SqlRow = Vec<cordis_package_wasm::SqlValue>;
type SqlTableKey = (String, String);

#[derive(Clone, Default)]
struct SqlTable {
  rows: Vec<SqlRow>,
  columns: Vec<String>,
  col_index: HashMap<String, usize>,
}

impl SqlTable {
  fn set_columns(&mut self, columns: Vec<String>) {
    self.col_index.clear();
    self.col_index.reserve(columns.len());
    for (idx, col) in columns.iter().enumerate() {
      self.col_index.insert(col.clone(), idx);
    }
    self.columns = columns;
  }

  fn resolve_col_index(&self, col: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    if let Some(&idx) = self.col_index.get(col) {
      return Ok(idx);
    }
    if let Some(idx) = col.strip_prefix("col_").and_then(|n| n.parse::<usize>().ok()) {
      return Ok(idx);
    }
    if self.columns.is_empty() && col == "id" {
      return Ok(0);
    }
    Err(cordis_package_wasm::SqlError::InvalidQuery(format!("unknown column `{col}` in WHERE clause")))
  }
}

type SqlTablesMap = HashMap<SqlTableKey, SqlTable>;

#[derive(Clone)]
enum SqlPredicateOp {
  Eq(cordis_package_wasm::SqlValue),
  IsNull,
  IsNotNull,
}

#[derive(Clone)]
struct SqlPredicate {
  col: String,
  op: SqlPredicateOp,
}

#[derive(Clone)]
enum SqlStagedOp {
  CreateTable { table: String, columns: Vec<String>, if_not_exists: bool },
  Insert { table: String, columns: Option<Vec<String>>, values: SqlRow },
  Delete { table: String, predicates: Vec<SqlPredicate> },
}

impl SqlStagedOp {
  fn table(&self) -> &str {
    match self {
      Self::CreateTable { table, .. } | Self::Insert { table, .. } | Self::Delete { table, .. } => table.as_str(),
    }
  }
}

#[derive(Default)]
struct SqlOverlay {
  touched: HashMap<SqlTableKey, Option<SqlTable>>,
  op_count: usize,
  table_delta: isize,
  row_delta: isize,
}

impl SqlOverlay {
  fn get<'a>(&'a self, base: &'a SqlTablesMap, key: &SqlTableKey) -> Option<&'a SqlTable> {
    match self.touched.get(key) {
      Some(opt) => opt.as_ref(),
      None => base.get(key),
    }
  }
}

struct SqlTxState {
  conn_id: String,
  db: String,
  base_version: u64,
  overlay: SqlOverlay,
  ops: Vec<SqlStagedOp>,
}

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

#[derive(Default)]
struct SqlTablesState {
  tables: SqlTablesMap,
  total_rows: usize,
  version: u64,
}

trait SqlTableStore {
  fn get_table(&self, key: &SqlTableKey) -> Option<&SqlTable>;
  fn table_count(&self) -> usize;
  fn total_rows(&self) -> usize;
  fn get_table_mut(&mut self, key: &SqlTableKey) -> Option<&mut SqlTable>;
  fn insert_table(&mut self, key: SqlTableKey, table: SqlTable);
  fn remove_table(&mut self, key: &SqlTableKey);
  fn add_rows(&mut self, delta: isize);
}

impl SqlTableStore for SqlTablesState {
  fn get_table(&self, key: &SqlTableKey) -> Option<&SqlTable> {
    self.tables.get(key)
  }
  fn table_count(&self) -> usize {
    self.tables.len()
  }
  fn total_rows(&self) -> usize {
    self.total_rows
  }
  fn get_table_mut(&mut self, key: &SqlTableKey) -> Option<&mut SqlTable> {
    self.tables.get_mut(key)
  }
  fn insert_table(&mut self, key: SqlTableKey, table: SqlTable) {
    self.tables.insert(key, table);
  }
  fn remove_table(&mut self, key: &SqlTableKey) {
    self.tables.remove(key);
  }
  fn add_rows(&mut self, delta: isize) {
    self.total_rows = self.total_rows.saturating_add_signed(delta);
  }
}

struct SqlOverlayStore<'a> {
  base: &'a SqlTablesState,
  overlay: &'a mut SqlOverlay,
}

impl SqlTableStore for SqlOverlayStore<'_> {
  fn get_table(&self, key: &SqlTableKey) -> Option<&SqlTable> {
    self.overlay.get(&self.base.tables, key)
  }
  fn table_count(&self) -> usize {
    self.base.tables.len().saturating_add_signed(self.overlay.table_delta)
  }
  fn total_rows(&self) -> usize {
    self.base.total_rows.saturating_add_signed(self.overlay.row_delta)
  }
  fn get_table_mut(&mut self, key: &SqlTableKey) -> Option<&mut SqlTable> {
    if !self.overlay.touched.contains_key(key) {
      let base_table = self.base.tables.get(key)?;
      self.overlay.touched.insert(key.clone(), Some(base_table.clone()));
    }
    self.overlay.touched.get_mut(key).and_then(Option::as_mut)
  }
  fn insert_table(&mut self, key: SqlTableKey, table: SqlTable) {
    self.overlay.touched.insert(key, Some(table));
    self.overlay.table_delta += 1;
  }
  fn remove_table(&mut self, key: &SqlTableKey) {
    self.overlay.touched.insert(key.clone(), None);
    self.overlay.table_delta -= 1;
  }
  fn add_rows(&mut self, delta: isize) {
    self.overlay.row_delta += delta;
  }
}

struct InMemorySqlBackend {
  state: Mutex<SqlTablesState>,
  connections: Mutex<HashMap<String, String>>,
  transactions: Mutex<HashMap<String, SqlTxState>>,
  next_id: AtomicU64,
  limits: InMemorySqlLimits,
}

impl InMemorySqlBackend {
  fn new() -> Arc<Self> {
    Self::with_limits(InMemorySqlLimits::default())
  }
  fn with_limits(limits: InMemorySqlLimits) -> Arc<Self> {
    Arc::new(Self { state: Mutex::new(SqlTablesState::default()), connections: Mutex::new(HashMap::new()), transactions: Mutex::new(HashMap::new()), next_id: AtomicU64::new(1), limits })
  }
  fn limit_err(msg: impl Into<String>) -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::LimitExceeded(msg.into())
  }
  fn lock_err() -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::Connection("in-memory sql store lock poisoned".to_owned())
  }
  fn apply_op_to_store(&self, store: &mut impl SqlTableStore, db: &str, op: &SqlStagedOp) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    let key = (db.to_owned(), op.table().to_owned());
    let existing = store.get_table(&key);
    let exists = existing.is_some();
    if !exists && matches!(op, SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. }) && store.table_count() >= self.limits.max_tables {
      return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
    }
    if matches!(op, SqlStagedOp::Insert { .. }) {
      let existing_rows = existing.map_or(0, |t| t.rows.len());
      if existing_rows >= self.limits.max_rows_per_table {
        return Err(Self::limit_err(format!("in-memory sql table `{}` row limit exceeded (max {})", key.1, self.limits.max_rows_per_table)));
      }
      if store.total_rows() >= self.limits.max_total_rows {
        return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
      }
    }
    match op {
      SqlStagedOp::Delete { .. } => {
        let Some(table) = store.get_table_mut(&key) else {
          let empty = SqlTable::default();
          Self::validate_delete_predicates(&empty, op)?;
          return Ok(cordis_package_wasm::SqlExecuteResult::default());
        };
        let before_rows = table.rows.len();
        let res = Self::apply_op(table, op, true)?;
        let removed = before_rows.saturating_sub(table.rows.len());
        let remove_empty = table.rows.is_empty() && table.columns.is_empty();
        if removed > 0 {
          store.add_rows(-(removed as isize));
        }
        if remove_empty {
          store.remove_table(&key);
        }
        Ok(res)
      }
      SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. } => {
        if let Some(table) = store.get_table_mut(&key) {
          let before_rows = table.rows.len();
          let res = Self::apply_op(table, op, true)?;
          let added = table.rows.len().saturating_sub(before_rows);
          if added > 0 {
            store.add_rows(added as isize);
          }
          Ok(res)
        } else {
          let mut table = SqlTable::default();
          let res = Self::apply_op(&mut table, op, false)?;
          let added = table.rows.len();
          store.insert_table(key, table);
          if added > 0 {
            store.add_rows(added as isize);
          }
          Ok(res)
        }
      }
    }
  }
  fn strip_ident(raw: &str) -> String {
    raw.trim().trim_matches(['"', '`', '\'']).to_ascii_lowercase()
  }
  fn parse_ident(raw: &str) -> Result<String, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let t = raw.trim();
    if t.is_empty() {
      return Err(SqlError::InvalidQuery("empty SQL identifier".into()));
    }
    let bytes = t.as_bytes();
    if matches!(bytes[0], b'"' | b'`') {
      let quote = bytes[0];
      let mut out = String::with_capacity(t.len().saturating_sub(2));
      let mut i = 1usize;
      while i < bytes.len() {
        if bytes[i] == quote {
          if i + 1 < bytes.len() && bytes[i + 1] == quote {
            out.push(quote as char);
            i += 2;
            continue;
          }
          if i + 1 != bytes.len() {
            return Err(SqlError::InvalidQuery(format!("unexpected trailing tokens in SQL identifier `{t}`")));
          }
          let lower = out.to_ascii_lowercase();
          if lower.is_empty() {
            return Err(SqlError::InvalidQuery("empty quoted SQL identifier".into()));
          }
          return Ok(lower);
        }
        let ch = t[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
      }
      return Err(SqlError::InvalidQuery(format!("unterminated quoted SQL identifier `{t}`")));
    }
    if bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
      return Ok(t.to_ascii_lowercase());
    }
    Err(SqlError::InvalidQuery(format!("invalid SQL identifier `{t}`")))
  }
  fn scan_quote_step(bytes: &[u8], i: usize, active_quote: &mut Option<u8>) -> Option<usize> {
    let b = bytes[i];
    if let Some(q) = *active_quote {
      if b == q {
        if i + 1 < bytes.len() && bytes[i + 1] == q {
          return Some(i + 2);
        }
        *active_quote = None;
      }
      return Some(i + 1);
    }
    if matches!(b, b'\'' | b'"' | b'`') {
      *active_quote = Some(b);
      return Some(i + 1);
    }
    None
  }
  fn find_keyword_ascii(s: &str, kw: &str) -> Result<Option<usize>, cordis_package_wasm::SqlError> {
    let bytes = s.as_bytes();
    let kbytes = kw.as_bytes();
    if kbytes.is_empty() {
      return Ok(None);
    }
    let mut active_quote: Option<u8> = None;
    let mut found: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
      if let Some(next_i) = Self::scan_quote_step(bytes, i, &mut active_quote) {
        i = next_i;
        continue;
      }
      if found.is_none() && i + kbytes.len() <= bytes.len() && bytes[i..i + kbytes.len()].eq_ignore_ascii_case(kbytes) {
        let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
        let after = i + kbytes.len();
        let after_ok = after == bytes.len() || bytes[after].is_ascii_whitespace();
        if before_ok && after_ok {
          found = Some(i);
        }
      }
      i += 1;
    }
    if active_quote.is_some() {
      return Err(cordis_package_wasm::SqlError::InvalidQuery("unterminated quote in SQL clause".into()));
    }
    Ok(found)
  }
  fn find_unquoted_eq(s: &str) -> Result<Option<usize>, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let bytes = s.as_bytes();
    let mut active_quote: Option<u8> = None;
    let mut eq_pos: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
      if let Some(next_i) = Self::scan_quote_step(bytes, i, &mut active_quote) {
        i = next_i;
        continue;
      }
      if bytes[i] == b'=' {
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        let next = bytes.get(i + 1).copied();
        if matches!(prev, Some(b'!' | b'<' | b'>' | b'=')) || next == Some(b'=') {
          return Err(SqlError::InvalidQuery(format!("unsupported comparison operator in WHERE predicate `{s}`")));
        }
        if eq_pos.is_some() {
          return Err(SqlError::InvalidQuery(format!("unsupported multiple `=` in WHERE predicate `{s}`")));
        }
        eq_pos = Some(i);
      }
      i += 1;
    }
    if active_quote.is_some() {
      return Err(SqlError::InvalidQuery("unterminated quote in WHERE predicate".into()));
    }
    Ok(eq_pos)
  }
  fn split_csv_quote_aware(input: &str) -> Result<Vec<&str>, cordis_package_wasm::SqlError> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    while i < bytes.len() {
      match bytes[i] {
        b'\'' => {
          if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            continue;
          }
          in_single = !in_single;
        }
        b',' if !in_single => {
          parts.push(input[start..i].trim());
          start = i + 1;
        }
        _ => {}
      }
      i += 1;
    }
    if in_single {
      return Err(cordis_package_wasm::SqlError::InvalidQuery("unterminated string literal in SQL".into()));
    }
    parts.push(input[start..].trim());
    Ok(parts)
  }
  fn find_matching_paren(input: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'(') {
      return Err(cordis_package_wasm::SqlError::InvalidQuery("expected `(` in SQL clause".into()));
    }
    let mut in_single = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
      match bytes[i] {
        b'\'' => {
          if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            continue;
          }
          in_single = !in_single;
        }
        b'(' if !in_single => depth += 1,
        b')' if !in_single => {
          depth -= 1;
          if depth == 0 {
            return Ok(i);
          }
        }
        _ => {}
      }
      i += 1;
    }
    Err(cordis_package_wasm::SqlError::InvalidQuery("unterminated `(` in SQL clause".into()))
  }
  fn parse_literal_or_param(raw: &str, params: &[cordis_package_wasm::SqlValue], next_qmark: &mut usize) -> Result<cordis_package_wasm::SqlValue, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlValue};
    let t = raw.trim();
    if t == "?" {
      let idx = *next_qmark;
      *next_qmark += 1;
      return params.get(idx).cloned().ok_or_else(|| SqlError::InvalidQuery(format!("missing sql parameter at position {}", idx + 1)));
    }
    if let Some(rest) = t.strip_prefix('$') {
      let pos: usize = rest.parse().map_err(|_| SqlError::InvalidQuery(format!("invalid sql parameter placeholder `{t}`")))?;
      if pos == 0 {
        return Err(SqlError::InvalidQuery("sql parameter placeholder `$0` is invalid (1-indexed)".into()));
      }
      *next_qmark = (*next_qmark).max(pos);
      return params.get(pos - 1).cloned().ok_or_else(|| SqlError::InvalidQuery(format!("missing sql parameter `${pos}`")));
    }
    if t.eq_ignore_ascii_case("null") {
      return Ok(SqlValue::Null);
    }
    if t.eq_ignore_ascii_case("true") {
      return Ok(SqlValue::Bool(true));
    }
    if t.eq_ignore_ascii_case("false") {
      return Ok(SqlValue::Bool(false));
    }
    if t.starts_with('\'') {
      let bytes = t.as_bytes();
      let mut out = String::with_capacity(t.len().saturating_sub(2));
      let mut i = 1usize;
      while i < bytes.len() {
        if bytes[i] == b'\'' {
          if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            out.push('\'');
            i += 2;
            continue;
          }
          if i + 1 != bytes.len() {
            return Err(SqlError::InvalidQuery(format!("unexpected trailing tokens after SQL string literal `{t}`")));
          }
          return Ok(SqlValue::Text(out));
        }
        let ch = t[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
      }
      return Err(SqlError::InvalidQuery(format!("unterminated SQL string literal `{t}`")));
    }
    if let Ok(v) = t.parse::<i64>() {
      return Ok(SqlValue::S64(v));
    }
    if let Ok(v) = t.parse::<f64>() {
      return Ok(SqlValue::F64(v));
    }
    Err(SqlError::InvalidQuery(format!("unsupported sql value `{t}`")))
  }
  fn parse_where_clause(clause: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<Vec<SqlPredicate>, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let mut predicates = Vec::new();
    let mut rest = clause.trim();
    if rest.is_empty() {
      return Err(SqlError::InvalidQuery("empty WHERE clause".into()));
    }
    let mut next_qmark = 0usize;
    while !rest.is_empty() {
      let (part, next_rest) = match Self::find_keyword_ascii(rest, "AND")? {
        Some(idx) => {
          let after = rest[idx + 3..].trim();
          if after.is_empty() {
            return Err(SqlError::InvalidQuery("trailing AND in WHERE clause".into()));
          }
          (&rest[..idx], after)
        }
        None => (rest, ""),
      };
      let part = part.trim();
      if part.is_empty() {
        return Err(SqlError::InvalidQuery("empty predicate in WHERE clause".into()));
      }
      if Self::find_keyword_ascii(part, "OR")?.is_some() {
        return Err(SqlError::InvalidQuery(format!("unsupported OR in WHERE predicate `{part}`")));
      }
      if let Some(eq_idx) = Self::find_unquoted_eq(part)? {
        let col = Self::parse_ident(&part[..eq_idx])?;
        let val = Self::parse_literal_or_param(&part[eq_idx + 1..], params, &mut next_qmark)?;
        predicates.push(SqlPredicate { col, op: SqlPredicateOp::Eq(val) });
      } else {
        let upper = part.to_ascii_uppercase();
        if let Some(lhs) = upper.strip_suffix(" IS NOT NULL") {
          let col = Self::parse_ident(&part[..lhs.len()])?;
          predicates.push(SqlPredicate { col, op: SqlPredicateOp::IsNotNull });
        } else if let Some(lhs) = upper.strip_suffix(" IS NULL") {
          let col = Self::parse_ident(&part[..lhs.len()])?;
          predicates.push(SqlPredicate { col, op: SqlPredicateOp::IsNull });
        } else {
          return Err(SqlError::InvalidQuery(format!("unsupported WHERE predicate `{part}`")));
        }
      }
      rest = next_rest;
    }
    Ok(predicates)
  }
  fn parse_table_and_where(rest: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<(String, Vec<SqlPredicate>), cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let (table_part, where_part) = match Self::find_keyword_ascii(rest, "WHERE")? {
      Some(idx) => (&rest[..idx], Some(rest[idx + 5..].trim())),
      None => (rest, None),
    };
    let mut tokens = table_part.split_whitespace();
    let raw_table = tokens.next().unwrap_or("");
    if let Some(extra) = tokens.next() {
      return Err(SqlError::InvalidQuery(format!("unsupported trailing clause `{extra}` after table name")));
    }
    let table = Self::strip_ident(raw_table);
    if table.is_empty() {
      return Err(SqlError::InvalidQuery("SQL query requires a table name".into()));
    }
    let predicates = match where_part {
      Some(clause) => Self::parse_where_clause(clause, params)?,
      None => Vec::new(),
    };
    Ok((table, predicates))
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
  fn parse_create_table_columns(after_table: &str) -> Vec<String> {
    let Some(open) = after_table.find('(') else { return Vec::new() };
    let Some(close) = after_table.rfind(')') else { return Vec::new() };
    if close <= open + 1 {
      return Vec::new();
    }
    after_table[open + 1..close]
      .split(',')
      .filter_map(|def| {
        let first = def.split_whitespace().next()?;
        let name = Self::strip_ident(first);
        let upper = name.to_ascii_uppercase();
        (!name.is_empty() && !matches!(upper.as_str(), "PRIMARY" | "FOREIGN" | "UNIQUE" | "CHECK" | "CONSTRAINT")).then_some(name)
      })
      .collect()
  }
  fn parse_insert(rest: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<SqlStagedOp, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let table_end = rest.find(|c: char| c.is_whitespace() || c == '(').unwrap_or(rest.len());
    let table = Self::strip_ident(&rest[..table_end]);
    if table.is_empty() {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a table name".into()));
    }
    let mut tail = rest[table_end..].trim_start();
    let columns = if tail.starts_with('(') {
      let close = Self::find_matching_paren(tail)?;
      let inner = tail[1..close].trim();
      if inner.is_empty() {
        return Err(SqlError::InvalidQuery("INSERT INTO column list cannot be empty".into()));
      }
      let mut cols = Vec::new();
      let mut seen = HashSet::new();
      for raw_col in inner.split(',') {
        let col = Self::strip_ident(raw_col);
        if col.is_empty() {
          return Err(SqlError::InvalidQuery("empty column name in INSERT INTO column list".into()));
        }
        if !seen.insert(col.clone()) {
          return Err(SqlError::InvalidQuery(format!("duplicate column `{col}` in INSERT INTO column list")));
        }
        cols.push(col);
      }
      tail = tail[close + 1..].trim_start();
      Some(cols)
    } else {
      None
    };
    if tail.len() < 6 || !tail[..6].eq_ignore_ascii_case("VALUES") {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a VALUES (...) clause".into()));
    }
    let after_values = &tail[6..];
    if !after_values.is_empty() && !after_values.starts_with(|c: char| c.is_whitespace() || c == '(') {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a VALUES (...) clause".into()));
    }
    let vals_tail = after_values.trim_start();
    if !vals_tail.starts_with('(') {
      return Err(SqlError::InvalidQuery("INSERT INTO VALUES requires a parenthesized value list".into()));
    }
    let close = Self::find_matching_paren(vals_tail)?;
    if !vals_tail[close + 1..].trim().is_empty() {
      return Err(SqlError::InvalidQuery(format!("unexpected trailing tokens after INSERT VALUES: `{}`", vals_tail[close + 1..].trim())));
    }
    let inner = vals_tail[1..close].trim();
    if inner.is_empty() {
      return Err(SqlError::InvalidQuery("INSERT INTO VALUES (...) cannot be empty".into()));
    }
    let raw_vals = Self::split_csv_quote_aware(inner)?;
    let mut values = Vec::with_capacity(raw_vals.len());
    let mut next_qmark = 0usize;
    for raw in raw_vals {
      if raw.is_empty() {
        return Err(SqlError::InvalidQuery("empty value in INSERT INTO VALUES (...)".into()));
      }
      values.push(Self::parse_literal_or_param(raw, params, &mut next_qmark)?);
    }
    if let Some(ref cols) = columns
      && cols.len() != values.len()
    {
      return Err(SqlError::InvalidQuery(format!("INSERT INTO column count ({}) does not match VALUES count ({})", cols.len(), values.len())));
    }
    Ok(SqlStagedOp::Insert { table, columns, values })
  }
  fn apply_op(table: &mut SqlTable, op: &SqlStagedOp, table_exists: bool) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlExecuteResult, SqlValue};
    match op {
      SqlStagedOp::CreateTable { table: table_name, columns, if_not_exists } => {
        let already_exists = table_exists || !table.columns.is_empty() || !table.rows.is_empty();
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
        let row = match columns {
          Some(cols) => {
            if table.columns.is_empty() {
              table.set_columns(cols.clone());
              values.clone()
            } else {
              let mut row = vec![SqlValue::Null; table.columns.len()];
              for (col, val) in cols.iter().zip(values.iter()) {
                let Some(&idx) = table.col_index.get(col) else {
                  return Err(SqlError::InvalidQuery(format!("unknown column `{col}` in INSERT INTO")));
                };
                row[idx] = val.clone();
              }
              row
            }
          }
          None => {
            if !table.columns.is_empty() && values.len() != table.columns.len() {
              return Err(SqlError::InvalidQuery(format!("INSERT INTO VALUES count ({}) does not match table column count ({})", values.len(), table.columns.len())));
            }
            values.clone()
          }
        };
        table.rows.push(row);
        Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(table.rows.len() as i64) })
      }
      SqlStagedOp::Delete { predicates, .. } => {
        if predicates.is_empty() {
          let removed = table.rows.len() as u64;
          table.rows.clear();
          return Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None });
        }
        // Validate and resolve all WHERE predicates before mutating rows so errors never wipe the table.
        let resolved = Self::resolve_predicates(table, predicates)?;
        let before = table.rows.len();
        table.rows.retain(|row| !Self::row_matches_resolved(row, &resolved));
        let removed = (before - table.rows.len()) as u64;
        Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None })
      }
    }
  }
  fn run_query_with_table<'a>(
    sql: &str, params: &[cordis_package_wasm::SqlValue], lookup: impl FnOnce(&str) -> Option<&'a SqlTable>,
  ) -> Result<cordis_package_wasm::SqlRowSet, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlColumn, SqlError, SqlRowSet, SqlValue};
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper == "SELECT 1" {
      return Ok(SqlRowSet { columns: vec![SqlColumn { name: "1".into(), type_name: "s64".into() }], rows: vec![vec![SqlValue::S64(1)]] });
    }
    if upper == "SELECT $1" || upper == "SELECT ?" {
      let val = params.first().cloned().unwrap_or(SqlValue::Null);
      return Ok(SqlRowSet { columns: vec![SqlColumn { name: "value".into(), type_name: "any".into() }], rows: vec![vec![val]] });
    }
    if upper.starts_with("SELECT * FROM ") {
      let rest = trimmed["SELECT * FROM ".len()..].trim();
      let (table_name, predicates) = Self::parse_table_and_where(rest, params)?;
      let empty = SqlTable::default();
      let table = lookup(&table_name).unwrap_or(&empty);
      let resolved = Self::resolve_predicates(table, &predicates)?;
      let rows: Vec<SqlRow> = if resolved.is_empty() { table.rows.clone() } else { table.rows.iter().filter(|row| Self::row_matches_resolved(row, &resolved)).cloned().collect() };
      let col_count = rows.first().map_or(table.columns.len(), Vec::len);
      let cols = (0..col_count).map(|i| SqlColumn { name: table.columns.get(i).cloned().unwrap_or_else(|| format!("col_{i}")), type_name: "any".into() }).collect();
      return Ok(SqlRowSet { columns: cols, rows });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql query: {trimmed}")))
  }
  fn parse_execute(sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<SqlStagedOp, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE ") {
      let mut rest = trimmed["CREATE TABLE ".len()..].trim();
      let if_not_exists = if rest.len() >= 14 && rest[..14].eq_ignore_ascii_case("IF NOT EXISTS ") {
        rest = rest[14..].trim();
        true
      } else {
        false
      };
      let table = Self::strip_ident(rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or(""));
      if table.is_empty() {
        return Err(SqlError::InvalidQuery("CREATE TABLE requires a table name".into()));
      }
      let columns = Self::parse_create_table_columns(rest);
      return Ok(SqlStagedOp::CreateTable { table, columns, if_not_exists });
    }
    if upper.starts_with("INSERT INTO ") {
      let rest = trimmed["INSERT INTO ".len()..].trim();
      return Self::parse_insert(rest, params);
    }
    if upper.starts_with("DELETE FROM ") {
      let rest = trimmed["DELETE FROM ".len()..].trim();
      let (table, predicates) = Self::parse_table_and_where(rest, params)?;
      return Ok(SqlStagedOp::Delete { table, predicates });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql execute: {trimmed}")))
  }
}

impl cordis_package_wasm::SqlBackend for InMemorySqlBackend {
  fn open<'a>(&'a self, database: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let db = database.to_owned();
    Box::pin(async move {
      let mut conns = self.connections.lock().map_err(|_| Self::lock_err())?;
      if conns.len() >= self.limits.max_connections {
        return Err(Self::limit_err(format!("in-memory sql connection limit exceeded (max {})", self.limits.max_connections)));
      }
      let id = format!("sql-conn-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      conns.insert(id.clone(), db);
      Ok(id)
    })
  }
  fn close_connection<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      self.connections.lock().map_err(|_| Self::lock_err())?.remove(&id);
      self.transactions.lock().map_err(|_| Self::lock_err())?.retain(|_, tx| tx.conn_id != id);
      Ok(())
    })
  }
  fn query<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    let (id, sql, params) = (connection_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let st = self.state.lock().map_err(|_| Self::lock_err())?;
      Self::run_query_with_table(&sql, &params, |table| st.tables.get(&(db.clone(), table.to_owned())))
    })
  }
  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (connection_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let op = Self::parse_execute(&sql, &params)?;
      let mut st = self.state.lock().map_err(|_| Self::lock_err())?;
      let res = self.apply_op_to_store(&mut *st, &db, &op)?;
      st.version = st.version.wrapping_add(1);
      Ok(res)
    })
  }
  fn begin<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      if txs.len() >= self.limits.max_transactions {
        return Err(Self::limit_err(format!("in-memory sql transaction limit exceeded (max {})", self.limits.max_transactions)));
      }
      let base_version = self.state.lock().map_err(|_| Self::lock_err())?.version;
      let tx_id = format!("sql-tx-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      txs.insert(tx_id.clone(), SqlTxState { conn_id: id, db, base_version, overlay: SqlOverlay::default(), ops: Vec::new() });
      Ok(tx_id)
    })
  }
  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      let tx = txs.get(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let st = self.state.lock().map_err(|_| Self::lock_err())?;
      Self::run_query_with_table(&sql, &params, |table| tx.overlay.get(&st.tables, &(tx.db.clone(), table.to_owned())))
    })
  }
  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let op = Self::parse_execute(&sql, &params)?;
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      let tx = txs.get_mut(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      if tx.overlay.op_count >= self.limits.max_tx_ops {
        return Err(Self::limit_err(format!("in-memory sql transaction operation limit exceeded (max {})", self.limits.max_tx_ops)));
      }
      let st = self.state.lock().map_err(|_| Self::lock_err())?;
      let mut overlay_store = SqlOverlayStore { base: &st, overlay: &mut tx.overlay };
      let res = self.apply_op_to_store(&mut overlay_store, &tx.db, &op)?;
      tx.overlay.op_count += 1;
      tx.ops.push(op);
      Ok(res)
    })
  }
  fn commit<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      let tx = txs.get(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let mut st = self.state.lock().map_err(|_| Self::lock_err())?;
      if st.version == tx.base_version {
        let new_table_count = st.tables.len().saturating_add_signed(tx.overlay.table_delta);
        let new_total_rows = st.total_rows.saturating_add_signed(tx.overlay.row_delta);
        if new_table_count > self.limits.max_tables {
          return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
        }
        if new_total_rows > self.limits.max_total_rows {
          return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
        }
        let Some(tx) = txs.remove(&id) else { return Ok(()) };
        for (key, entry) in tx.overlay.touched {
          match entry {
            Some(table) => {
              st.tables.insert(key, table);
            }
            None => {
              st.tables.remove(&key);
            }
          }
        }
        st.total_rows = new_total_rows;
        st.version = st.version.wrapping_add(1);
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
      let new_table_count = st.tables.len().saturating_add_signed(replay.table_delta);
      let new_total_rows = st.total_rows.saturating_add_signed(replay.row_delta);
      if new_table_count > self.limits.max_tables {
        return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
      }
      if new_total_rows > self.limits.max_total_rows {
        return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
      }
      txs.remove(&id);
      for (key, entry) in replay.touched {
        match entry {
          Some(table) => {
            st.tables.insert(key, table);
          }
          None => {
            st.tables.remove(&key);
          }
        }
      }
      st.total_rows = new_total_rows;
      st.version = st.version.wrapping_add(1);
      Ok(())
    })
  }
  fn rollback<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      self.transactions.lock().map_err(|_| Self::lock_err())?.remove(&id);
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
