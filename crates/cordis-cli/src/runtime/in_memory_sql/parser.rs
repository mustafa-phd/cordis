use super::InMemorySqlBackend;
use super::store::SqlStagedOp;
use std::collections::HashSet;

#[derive(Clone)]
pub(super) enum SqlPredicateOp {
  Eq(cordis_package_wasm::SqlValue),
  IsNull,
  IsNotNull,
}

#[derive(Clone)]
pub(super) struct SqlPredicate {
  pub(super) col: String,
  pub(super) op: SqlPredicateOp,
}

pub(super) enum ParsedSqlQuery {
  Immediate(cordis_package_wasm::SqlRowSet),
  SelectAll { table_name: String, predicates: Vec<SqlPredicate> },
}

impl InMemorySqlBackend {
  fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let pb = prefix.as_bytes();
    s.as_bytes().get(..pb.len()).is_some_and(|head| head.eq_ignore_ascii_case(pb)).then(|| &s[pb.len()..])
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
    let Some(after_values) = Self::strip_ascii_prefix_ci(tail, "VALUES") else {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a VALUES (...) clause".into()));
    };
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

  pub(super) fn parse_query(sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<ParsedSqlQuery, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlColumn, SqlError, SqlRowSet, SqlValue};
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.eq_ignore_ascii_case("SELECT 1") {
      return Ok(ParsedSqlQuery::Immediate(SqlRowSet { columns: vec![SqlColumn { name: "1".into(), type_name: "s64".into() }], rows: vec![vec![SqlValue::S64(1)]] }));
    }
    if trimmed.eq_ignore_ascii_case("SELECT $1") || trimmed.eq_ignore_ascii_case("SELECT ?") {
      let val = params.first().cloned().unwrap_or(SqlValue::Null);
      return Ok(ParsedSqlQuery::Immediate(SqlRowSet { columns: vec![SqlColumn { name: "value".into(), type_name: "any".into() }], rows: vec![vec![val]] }));
    }
    if let Some(rest) = Self::strip_ascii_prefix_ci(trimmed, "SELECT * FROM ") {
      let (table_name, predicates) = Self::parse_table_and_where(rest.trim(), params)?;
      return Ok(ParsedSqlQuery::SelectAll { table_name, predicates });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql query: {trimmed}")))
  }

  pub(super) fn parse_execute(sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<SqlStagedOp, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if let Some(after_create) = Self::strip_ascii_prefix_ci(trimmed, "CREATE TABLE ") {
      let mut rest = after_create.trim();
      let if_not_exists = if let Some(after_ine) = Self::strip_ascii_prefix_ci(rest, "IF NOT EXISTS ") {
        rest = after_ine.trim();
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
    if let Some(after_insert) = Self::strip_ascii_prefix_ci(trimmed, "INSERT INTO ") {
      return Self::parse_insert(after_insert.trim(), params);
    }
    if let Some(after_delete) = Self::strip_ascii_prefix_ci(trimmed, "DELETE FROM ") {
      let (table, predicates) = Self::parse_table_and_where(after_delete.trim(), params)?;
      return Ok(SqlStagedOp::Delete { table, predicates });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql execute: {trimmed}")))
  }
}
