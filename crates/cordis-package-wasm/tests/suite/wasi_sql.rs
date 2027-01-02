//! Real compiled `cordis:sql/store@0.1.0` component integration tests.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat, mount_loaded, permissive_loader};
use cordis_core::Context;
use cordis_package_wasm::{
  SqlBackend, SqlColumn, SqlError, SqlExecuteResult, SqlFuture, SqlQuotaConfig, SqlRowSet, SqlStore, SqlValue, WasmPluginManifest, WasmResourceLimits, decl_wasm_manifest_schema,
  diff_manifest_capabilities, infer_capability_for_wit_interface, inspect_wasm_component, manifest_canonical_digest, validate_sql_database_name,
};
use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
};

type StagedTx = (String, Vec<(String, i64)>);

struct InMemorySqlBackend {
  committed: Mutex<HashMap<String, Vec<(String, i64)>>>,
  connections: Mutex<HashMap<String, String>>,
  transactions: Mutex<HashMap<String, StagedTx>>,
  next_id: AtomicUsize,
  close_count: AtomicUsize,
  commit_count: AtomicUsize,
  rollback_count: AtomicUsize,
}

impl InMemorySqlBackend {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      committed: Mutex::new(HashMap::new()),
      connections: Mutex::new(HashMap::new()),
      transactions: Mutex::new(HashMap::new()),
      next_id: AtomicUsize::new(1),
      close_count: AtomicUsize::new(0),
      commit_count: AtomicUsize::new(0),
      rollback_count: AtomicUsize::new(0),
    })
  }

  fn committed_rows(&self, db: &str) -> Vec<(String, i64)> {
    self.committed.lock().unwrap().get(db).cloned().unwrap_or_default()
  }

  fn run_query(&self, db: &str, sql: &str, params: &[SqlValue]) -> Result<SqlRowSet, SqlError> {
    match sql {
      "SELECT_BY_NAME" => {
        let filter = match params.first() {
          Some(SqlValue::Text(s)) => s.as_str(),
          _ => return Err(SqlError::InvalidQuery("expected text parameter".into())),
        };
        let rows = self.committed_rows(db).into_iter().filter(|(name, _)| name == filter).map(|(name, val)| vec![SqlValue::Text(name), SqlValue::S64(val)]).collect();
        Ok(SqlRowSet { columns: vec![SqlColumn { name: "name".into(), type_name: "text".into() }, SqlColumn { name: "val".into(), type_name: "s64".into() }], rows })
      }
      "SELECT_OVERSIZED_BYTES" => Ok(SqlRowSet { columns: vec![SqlColumn { name: "blob".into(), type_name: "blob".into() }], rows: vec![vec![SqlValue::Blob(vec![0xAB; 4096])]] }),
      "SELECT_TOO_MANY_ROWS" => Ok(SqlRowSet { columns: vec![SqlColumn { name: "n".into(), type_name: "s64".into() }], rows: (0..10).map(|i| vec![SqlValue::S64(i)]).collect() }),
      _ => Err(SqlError::InvalidQuery(format!("unsupported query: {sql}"))),
    }
  }
}

impl SqlBackend for InMemorySqlBackend {
  fn open<'a>(&'a self, database: &'a str) -> SqlFuture<'a, String> {
    let db = database.to_owned();
    Box::pin(async move {
      let id = format!("conn-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      self.connections.lock().unwrap().insert(id.clone(), db);
      Ok(id)
    })
  }

  fn close_connection<'a>(&'a self, connection_id: &'a str) -> SqlFuture<'a, ()> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      self.connections.lock().unwrap().remove(&id);
      self.close_count.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
  }

  fn query<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
    let id = connection_id.to_owned();
    let sql = sql.to_owned();
    let params = params.to_vec();
    Box::pin(async move {
      if sql == "SELECT_HANG" {
        std::future::pending::<()>().await;
      }
      let db = self.connections.lock().unwrap().get(&id).cloned().ok_or_else(|| SqlError::Connection("unknown connection".into()))?;
      self.run_query(&db, &sql, &params)
    })
  }

  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
    let id = connection_id.to_owned();
    let sql = sql.to_owned();
    let params = params.to_vec();
    Box::pin(async move {
      if sql != "INSERT" {
        return Err(SqlError::InvalidQuery(format!("unsupported execute: {sql}")));
      }
      let db = self.connections.lock().unwrap().get(&id).cloned().ok_or_else(|| SqlError::Connection("unknown connection".into()))?;
      let (name, val) = match params.as_slice() {
        [SqlValue::Text(n), SqlValue::S64(v)] => (n.clone(), *v),
        _ => return Err(SqlError::InvalidQuery("expected [text, s64] params".into())),
      };
      let mut committed = self.committed.lock().unwrap();
      let entry = committed.entry(db).or_default();
      entry.push((name, val));
      Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(entry.len() as i64) })
    })
  }

  fn begin<'a>(&'a self, connection_id: &'a str) -> SqlFuture<'a, String> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      let db = self.connections.lock().unwrap().get(&id).cloned().ok_or_else(|| SqlError::Connection("unknown connection".into()))?;
      let tx_id = format!("tx-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      self.transactions.lock().unwrap().insert(tx_id.clone(), (db, Vec::new()));
      Ok(tx_id)
    })
  }

  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
    let id = tx_id.to_owned();
    let sql = sql.to_owned();
    let params = params.to_vec();
    Box::pin(async move {
      let db = self.transactions.lock().unwrap().get(&id).map(|(db, _)| db.clone()).ok_or_else(|| SqlError::Connection("unknown tx".into()))?;
      self.run_query(&db, &sql, &params)
    })
  }

  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
    let id = tx_id.to_owned();
    let sql = sql.to_owned();
    let params = params.to_vec();
    Box::pin(async move {
      if sql != "INSERT" {
        return Err(SqlError::InvalidQuery(format!("unsupported tx_execute: {sql}")));
      }
      let (name, val) = match params.as_slice() {
        [SqlValue::Text(n), SqlValue::S64(v)] => (n.clone(), *v),
        _ => return Err(SqlError::InvalidQuery("expected [text, s64] params".into())),
      };
      let mut txs = self.transactions.lock().unwrap();
      let (_, staged) = txs.get_mut(&id).ok_or_else(|| SqlError::Connection("unknown tx".into()))?;
      staged.push((name, val));
      Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(staged.len() as i64) })
    })
  }

  fn commit<'a>(&'a self, tx_id: &'a str) -> SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      let (db, staged) = self.transactions.lock().unwrap().remove(&id).ok_or_else(|| SqlError::Connection("unknown tx".into()))?;
      self.committed.lock().unwrap().entry(db).or_default().extend(staged);
      self.commit_count.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
  }

  fn rollback<'a>(&'a self, tx_id: &'a str) -> SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      self.transactions.lock().unwrap().remove(&id);
      self.rollback_count.fetch_add(1, Ordering::AcqRel);
      Ok(())
    })
  }
}

/// Builds a real `cordis:plugin/guest@1.0.0` component importing `cordis:sql/store@0.1.0`.
/// - `on-call("open", db_name)`: calls `open(db_name)` and returns `b"ok"` or error tag+message.
/// - `on-call("exec_query", _)`: opens `"app"`, executes `INSERT` with `[Text("alice"), S64(42)]`,
///   queries `SELECT_BY_NAME` with `[Text("alice")]`, returns `b"ok"`.
/// - `on-call("tx_commit", _)`: opens `"app"`, begins tx, executes `INSERT` with `[Text("bob"), S64(7)]`,
///   commits tx, returns `b"ok"`.
/// - `on-call("tx_drop", _)`: opens `"app"`, begins tx, executes `INSERT` with `[Text("ghost"), S64(99)]`,
///   drops tx handle without committing (verifying host auto-rollback on drop), returns `b"ok"`.
/// - `on-call("query", sql_str)`: opens `"app"`, runs `query(sql_str, [])`, returns `b"ok"` or error tag+message.
fn build_wasi_sql_component() -> Vec<u8> {
  let mem = mem_mod_wat(
    4,
    32768,
    r#"
      (data (i32.const 4096) "app")
      (data (i32.const 4112) "INSERT")
      (data (i32.const 4128) "SELECT_BY_NAME")
      (data (i32.const 4160) "alice")
      (data (i32.const 4176) "bob")
      (data (i32.const 4192) "ghost")
      (data (i32.const 4208) "ok")
      (data (i32.const 4224) "timeout")
      (data (i32.const 4240) "open")
      (data (i32.const 4256) "exec_query")
      (data (i32.const 4272) "tx_commit")
      (data (i32.const 4288) "tx_drop")
      (data (i32.const 4304) "query")
    "#,
  );
  let wat = format!(
    r#"(component
      (import "cordis:sql/store@0.1.0" (instance $sql
        (type $err-def (variant
          (case "access-denied" string)
          (case "invalid-query" string)
          (case "timeout")
          (case "connection" string)
          (case "limit-exceeded" string)
          (case "other" string)
        ))
        (export "error" (type $err (eq $err-def)))
        (type $val-def (variant
          (case "null")
          (case "bool" bool)
          (case "s64" s64)
          (case "f64" f64)
          (case "text" string)
          (case "blob" (list u8))
        ))
        (export "sql-value" (type $val (eq $val-def)))
        (type $col-def (record (field "name" string) (field "type-name" string)))
        (export "column" (type $col (eq $col-def)))
        (type $rs-def (record (field "columns" (list $col)) (field "rows" (list (list $val)))))
        (export "row-set" (type $rs (eq $rs-def)))
        (type $exec-def (record (field "rows-affected" u64) (field "last-insert-id" (option s64))))
        (export "execute-result" (type $exec (eq $exec-def)))
        (export "transaction" (type $tx (sub resource)))
        (export "connection" (type $conn (sub resource)))
        (export "open" (func (param "database" string) (result (result (own $conn) (error $err)))))
        (export "[method]connection.query" (func (param "self" (borrow $conn)) (param "sql" string) (param "params" (list $val)) (result (result $rs (error $err)))))
        (export "[method]connection.execute" (func (param "self" (borrow $conn)) (param "sql" string) (param "params" (list $val)) (result (result $exec (error $err)))))
        (export "[method]connection.begin" (func (param "self" (borrow $conn)) (result (result (own $tx) (error $err)))))
        (export "[method]transaction.execute" (func (param "self" (borrow $tx)) (param "sql" string) (param "params" (list $val)) (result (result $exec (error $err)))))
        (export "[method]transaction.commit" (func (param "self" (borrow $tx)) (result (result (error $err)))))
      ))
      (alias export $sql "connection" (type $conn-t))
      (alias export $sql "transaction" (type $tx-t))
      {mem}
      (core func $open-f (canon lower (func $sql "open") (memory $memory) (realloc $realloc)))
      (core func $conn-query-f (canon lower (func $sql "[method]connection.query") (memory $memory) (realloc $realloc)))
      (core func $conn-exec-f (canon lower (func $sql "[method]connection.execute") (memory $memory) (realloc $realloc)))
      (core func $conn-begin-f (canon lower (func $sql "[method]connection.begin") (memory $memory) (realloc $realloc)))
      (core func $tx-exec-f (canon lower (func $sql "[method]transaction.execute") (memory $memory) (realloc $realloc)))
      (core func $tx-commit-f (canon lower (func $sql "[method]transaction.commit") (memory $memory) (realloc $realloc)))
      (core func $conn-drop-f (canon resource.drop $conn-t))
      (core func $tx-drop-f (canon resource.drop $tx-t))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "s" "open" (func $open (param i32 i32 i32)))
        (import "s" "conn_query" (func $conn_query (param i32 i32 i32 i32 i32 i32)))
        (import "s" "conn_exec" (func $conn_exec (param i32 i32 i32 i32 i32 i32)))
        (import "s" "conn_begin" (func $conn_begin (param i32 i32)))
        (import "s" "tx_exec" (func $tx_exec (param i32 i32 i32 i32 i32 i32)))
        (import "s" "tx_commit" (func $tx_commit (param i32 i32)))
        (import "s" "conn_drop" (func $conn_drop (param i32)))
        (import "s" "tx_drop" (func $tx_drop (param i32)))

        (func $eq (param $a i32) (param $alen i32) (param $b i32) (param $blen i32) (result i32)
          (local $i i32)
          (if (i32.ne (local.get $alen) (local.get $blen)) (then (return (i32.const 0))))
          (block $done
            (loop $lp
              (br_if $done (i32.ge_u (local.get $i) (local.get $alen)))
              (if (i32.ne (i32.load8_u (i32.add (local.get $a) (local.get $i))) (i32.load8_u (i32.add (local.get $b) (local.get $i))))
                (then (return (i32.const 0))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lp)))
          (i32.const 1))

        ;; Return Ok(b"ok") via retptr 8192
        (func $ret_ok (result i32)
          (i32.store8 (i32.const 8192) (i32.const 0))
          (i32.store (i32.const 8196) (i32.const 4208))
          (i32.store (i32.const 8200) (i32.const 2))
          (i32.const 8192))

        ;; Return Err(msg) from a cordis:sql error laid out at $err_ptr:
        ;; error variant layout: disc (u8 at +0), payload string (ptr at +4, len at +8) for all cases except timeout (disc=2).
        (func $ret_sql_err (param $err_ptr i32) (result i32)
          (local $disc i32)
          (local.set $disc (i32.load8_u (local.get $err_ptr)))
          (i32.store8 (i32.const 8192) (i32.const 1))
          (if (i32.eq (local.get $disc) (i32.const 2))
            (then
              (i32.store (i32.const 8196) (i32.const 4224))
              (i32.store (i32.const 8200) (i32.const 7)))
            (else
              (i32.store (i32.const 8196) (i32.load (i32.add (local.get $err_ptr) (i32.const 4))))
              (i32.store (i32.const 8200) (i32.load (i32.add (local.get $err_ptr) (i32.const 8))))))
          (i32.const 8192))

        ;; Write 2 sql-value params [Text($name_ptr, $name_len), S64($val)] at 16384.
        ;; sql-value variant alignment=8, size=16:
        ;;   offset 0: disc (u8); offset 8: payload (text: ptr@+8, len@+12; s64: i64@+8)
        (func $write_insert_params (param $name_ptr i32) (param $name_len i32) (param $val i64)
          ;; elem 0: Text (disc=4) at 16384
          (i32.store8 (i32.const 16384) (i32.const 4))
          (i32.store (i32.const 16392) (local.get $name_ptr))
          (i32.store (i32.const 16396) (local.get $name_len))
          ;; elem 1: S64 (disc=2) at 16400
          (i32.store8 (i32.const 16400) (i32.const 2))
          (i64.store (i32.const 16408) (local.get $val)))

        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))

        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $conn i32)
          (local $tx i32)
          ;; method == "open"
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4240) (i32.const 4))
            (then
              (call $open (local.get $pp) (local.get $pl) (i32.const 12288))
              (if (i32.ne (i32.load8_u (i32.const 12288)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12292)))))
              (call $conn_drop (i32.load (i32.const 12292)))
              (return (call $ret_ok))))
          ;; Open "app" for all other methods
          (call $open (i32.const 4096) (i32.const 3) (i32.const 12288))
          (if (i32.ne (i32.load8_u (i32.const 12288)) (i32.const 0))
            (then (return (call $ret_sql_err (i32.const 12292)))))
          (local.set $conn (i32.load (i32.const 12292)))

          ;; method == "exec_query"
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4256) (i32.const 10))
            (then
              (call $write_insert_params (i32.const 4160) (i32.const 5) (i64.const 42))
              (call $conn_exec (local.get $conn) (i32.const 4112) (i32.const 6) (i32.const 16384) (i32.const 2) (i32.const 12320))
              (if (i32.ne (i32.load8_u (i32.const 12320)) (i32.const 0))
                (then
                  (call $conn_drop (local.get $conn))
                  (return (call $ret_sql_err (i32.const 12328)))))
              ;; Query SELECT_BY_NAME with [Text("alice")]
              (call $conn_query (local.get $conn) (i32.const 4128) (i32.const 14) (i32.const 16384) (i32.const 1) (i32.const 12384))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12384)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12388)))))
              ;; Verify rows.len == 1 (row-set at +4: columns.ptr@+4, columns.len@+8, rows.ptr@+12, rows.len@+16)
              (if (i32.ne (i32.load (i32.const 12400)) (i32.const 1))
                (then (unreachable)))
              (return (call $ret_ok))))

          ;; method == "tx_commit"
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4272) (i32.const 9))
            (then
              (call $conn_begin (local.get $conn) (i32.const 12320))
              (if (i32.ne (i32.load8_u (i32.const 12320)) (i32.const 0))
                (then
                  (call $conn_drop (local.get $conn))
                  (return (call $ret_sql_err (i32.const 12324)))))
              (local.set $tx (i32.load (i32.const 12324)))
              (call $write_insert_params (i32.const 4176) (i32.const 3) (i64.const 7))
              (call $tx_exec (local.get $tx) (i32.const 4112) (i32.const 6) (i32.const 16384) (i32.const 2) (i32.const 12352))
              (if (i32.ne (i32.load8_u (i32.const 12352)) (i32.const 0))
                (then
                  (call $tx_drop (local.get $tx))
                  (call $conn_drop (local.get $conn))
                  (return (call $ret_sql_err (i32.const 12360)))))
              (call $tx_commit (local.get $tx) (i32.const 12416))
              (call $tx_drop (local.get $tx))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12416)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12420)))))
              (return (call $ret_ok))))

          ;; method == "tx_drop" (drop uncommitted transaction -> host auto-rollbacks!)
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4288) (i32.const 7))
            (then
              (call $conn_begin (local.get $conn) (i32.const 12320))
              (if (i32.ne (i32.load8_u (i32.const 12320)) (i32.const 0))
                (then
                  (call $conn_drop (local.get $conn))
                  (return (call $ret_sql_err (i32.const 12324)))))
              (local.set $tx (i32.load (i32.const 12324)))
              (call $write_insert_params (i32.const 4192) (i32.const 5) (i64.const 99))
              (call $tx_exec (local.get $tx) (i32.const 4112) (i32.const 6) (i32.const 16384) (i32.const 2) (i32.const 12352))
              (call $tx_drop (local.get $tx))
              (call $conn_drop (local.get $conn))
              (return (call $ret_ok))))

          ;; method == "query"
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4304) (i32.const 5))
            (then
              (call $conn_query (local.get $conn) (local.get $pp) (local.get $pl) (i32.const 16384) (i32.const 0) (i32.const 12384))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12384)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12388)))))
              (return (call $ret_ok))))

          (call $conn_drop (local.get $conn))
          (call $ret_ok))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "s" (instance
          (export "open" (func $open-f))
          (export "conn_query" (func $conn-query-f))
          (export "conn_exec" (func $conn-exec-f))
          (export "conn_begin" (func $conn-begin-f))
          (export "tx_exec" (func $tx-exec-f))
          (export "tx_commit" (func $tx-commit-f))
          (export "conn_drop" (func $conn-drop-f))
          (export "tx_drop" (func $tx-drop-f))
        ))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("valid cordis:sql WAT component")
}

#[test]
fn sql_capability_inference_manifest_schema_and_validation() {
  assert_eq!(infer_capability_for_wit_interface("cordis:sql/store@0.1.0"), Some("allowed_sql_databases"));
  assert!(validate_sql_database_name("app_db-1.primary").is_ok());
  for bad_db in ["", "postgres://user:pass@host/db", "../escape"] {
    let err = validate_sql_database_name(bad_db).unwrap_err();
    assert!(err.to_string().contains("database") || err.to_string().contains("invalid") || err.to_string().contains("empty"), "unexpected error for {bad_db:?}: {err}");
  }

  let wasm = build_wasi_sql_component();
  let inspection = inspect_wasm_component(None, &wasm, true).expect("inspect sql component");
  assert!(inspection.inferred_capabilities.iter().any(|c| c.capability == "allowed_sql_databases"), "expected allowed_sql_databases in {:?}", inspection.inferred_capabilities);

  let empty_manifest = WasmPluginManifest::new("sql-plug");
  let diff_missing = diff_manifest_capabilities(&inspection.inferred_capabilities, &empty_manifest);
  assert!(diff_missing.missing_capabilities.contains(&"allowed_sql_databases"));

  let granted_manifest = WasmPluginManifest::new("sql-plug").with_allowed_sql_databases(["app"]);
  assert!(granted_manifest.has_policy_overrides());
  assert_ne!(manifest_canonical_digest(&empty_manifest), manifest_canonical_digest(&granted_manifest));
  let diff_ok = diff_manifest_capabilities(&inspection.inferred_capabilities, &granted_manifest);
  assert!(!diff_ok.missing_capabilities.contains(&"allowed_sql_databases"));

  let schema_json = serde_json::to_string(decl_wasm_manifest_schema()).unwrap();
  assert!(schema_json.contains("allowed_sql_databases"));
}

#[tokio::test]
async fn wasi_sql_component_executes_queries_transactions_auto_rollback_and_caps() {
  let backend = InMemorySqlBackend::new();
  let sql_store = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_result_bytes(1024).with_max_result_rows(5).with_query_timeout_ms(25));
  let loader = permissive_loader(WasmResourceLimits::default()).with_sql_store(sql_store).with_allowed_sql_databases(["app"]);

  let wasm = build_wasi_sql_component();
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sql-plug", wasm).await.expect("mount sql component");

  // 1. Parameterized execute + query succeeds.
  let out = handle.call_service("sql", "exec_query", Vec::new()).await.expect("exec_query must succeed");
  assert_eq!(out, b"ok");
  assert_eq!(backend.committed_rows("app"), vec![("alice".to_owned(), 42)]);

  // 2. Transaction commit persists staged rows.
  let out = handle.call_service("sql", "tx_commit", Vec::new()).await.expect("tx_commit must succeed");
  assert_eq!(out, b"ok");
  assert_eq!(backend.commit_count.load(Ordering::Acquire), 1);
  assert_eq!(backend.committed_rows("app"), vec![("alice".to_owned(), 42), ("bob".to_owned(), 7)]);

  // 3. Dropping uncommitted transaction automatically rolls back and does NOT persist staged row.
  let out = handle.call_service("sql", "tx_drop", Vec::new()).await.expect("tx_drop must succeed");
  assert_eq!(out, b"ok");
  // Yield once to allow the spawned async rollback task from Drop to run.
  tokio::task::yield_now().await;
  assert_eq!(backend.rollback_count.load(Ordering::Acquire), 1);
  assert_eq!(backend.committed_rows("app"), vec![("alice".to_owned(), 42), ("bob".to_owned(), 7)]);

  // 4. Capability denial: opening unauthorized database "secret" fails with access-denied.
  let denied = handle.call_service("sql", "open", b"secret".to_vec()).await.expect_err("unauthorized db must be denied");
  assert!(denied.to_string().contains("allowed_sql_databases"), "expected capability denial, got: {denied}");

  // 5. Result byte cap enforced.
  let byte_err = handle.call_service("sql", "query", b"SELECT_OVERSIZED_BYTES".to_vec()).await.expect_err("oversized bytes must fail");
  assert!(byte_err.to_string().contains("exceeds maximum allowed"), "expected byte cap error, got: {byte_err}");

  // 6. Result row cap enforced.
  let row_err = handle.call_service("sql", "query", b"SELECT_TOO_MANY_ROWS".to_vec()).await.expect_err("too many rows must fail");
  assert!(row_err.to_string().contains("exceed maximum allowed"), "expected row cap error, got: {row_err}");

  // 7. Query timeout enforced.
  let timeout_err = handle.call_service("sql", "query", b"SELECT_HANG".to_vec()).await.expect_err("hanging query must time out");
  assert!(timeout_err.to_string().contains("timeout"), "expected timeout error, got: {timeout_err}");

  let _ = fiber.dispose().await;
  tokio::task::yield_now().await;
  assert!(backend.close_count.load(Ordering::Acquire) >= 6);
}

/// Builds a component that tests lazy parameter lifting bounds:
/// - `on-call("many", _)`: passes 16 Null params (exceeding `max_params = 4`).
/// - `on-call("alias_text", _)`: passes 8 Text params all aliasing the same 1024-byte slice in guest memory (8192 logical bytes).
/// - `on-call("tx_retry_commit", _)`: begins tx, commits twice (1st fails, 2nd succeeds).
/// - `on-call("tx_fail_commit_drop", _)`: begins tx, attempts commit (fails), then drops tx handle (must auto-rollback).
fn build_wasi_sql_hardening_component() -> Vec<u8> {
  let mem = mem_mod_wat(
    4,
    32768,
    r#"
      (data (i32.const 4096) "app")
      (data (i32.const 4112) "SELECT 1")
      (data (i32.const 4128) "ok")
      (data (i32.const 4144) "timeout")
      (data (i32.const 4160) "many")
      (data (i32.const 4176) "alias_text")
      (data (i32.const 4192) "tx_retry_commit")
      (data (i32.const 4224) "tx_fail_commit_drop")
    "#,
  );
  let wat = format!(
    r#"(component
      (import "cordis:sql/store@0.1.0" (instance $sql
        (type $err-def (variant
          (case "access-denied" string)
          (case "invalid-query" string)
          (case "timeout")
          (case "connection" string)
          (case "limit-exceeded" string)
          (case "other" string)
        ))
        (export "error" (type $err (eq $err-def)))
        (type $val-def (variant
          (case "null")
          (case "bool" bool)
          (case "s64" s64)
          (case "f64" f64)
          (case "text" string)
          (case "blob" (list u8))
        ))
        (export "sql-value" (type $val (eq $val-def)))
        (type $col-def (record (field "name" string) (field "type-name" string)))
        (export "column" (type $col (eq $col-def)))
        (type $rs-def (record (field "columns" (list $col)) (field "rows" (list (list $val)))))
        (export "row-set" (type $rs (eq $rs-def)))
        (export "transaction" (type $tx (sub resource)))
        (export "connection" (type $conn (sub resource)))
        (export "open" (func (param "database" string) (result (result (own $conn) (error $err)))))
        (export "[method]connection.query" (func (param "self" (borrow $conn)) (param "sql" string) (param "params" (list $val)) (result (result $rs (error $err)))))
        (export "[method]connection.begin" (func (param "self" (borrow $conn)) (result (result (own $tx) (error $err)))))
        (export "[method]transaction.commit" (func (param "self" (borrow $tx)) (result (result (error $err)))))
      ))
      (alias export $sql "connection" (type $conn-t))
      (alias export $sql "transaction" (type $tx-t))
      {mem}
      (core func $open-f (canon lower (func $sql "open") (memory $memory) (realloc $realloc)))
      (core func $conn-query-f (canon lower (func $sql "[method]connection.query") (memory $memory) (realloc $realloc)))
      (core func $conn-begin-f (canon lower (func $sql "[method]connection.begin") (memory $memory) (realloc $realloc)))
      (core func $tx-commit-f (canon lower (func $sql "[method]transaction.commit") (memory $memory) (realloc $realloc)))
      (core func $conn-drop-f (canon resource.drop $conn-t))
      (core func $tx-drop-f (canon resource.drop $tx-t))
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "s" "open" (func $open (param i32 i32 i32)))
        (import "s" "conn_query" (func $conn_query (param i32 i32 i32 i32 i32 i32)))
        (import "s" "conn_begin" (func $conn_begin (param i32 i32)))
        (import "s" "tx_commit" (func $tx_commit (param i32 i32)))
        (import "s" "conn_drop" (func $conn_drop (param i32)))
        (import "s" "tx_drop" (func $tx_drop (param i32)))

        (func $eq (param $a i32) (param $alen i32) (param $b i32) (param $blen i32) (result i32)
          (local $i i32)
          (if (i32.ne (local.get $alen) (local.get $blen)) (then (return (i32.const 0))))
          (block $done
            (loop $lp
              (br_if $done (i32.ge_u (local.get $i) (local.get $alen)))
              (if (i32.ne (i32.load8_u (i32.add (local.get $a) (local.get $i))) (i32.load8_u (i32.add (local.get $b) (local.get $i))))
                (then (return (i32.const 0))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $lp)))
          (i32.const 1))

        (func $ret_ok (result i32)
          (i32.store8 (i32.const 8192) (i32.const 0))
          (i32.store (i32.const 8196) (i32.const 4128))
          (i32.store (i32.const 8200) (i32.const 2))
          (i32.const 8192))

        (func $ret_sql_err (param $err_ptr i32) (result i32)
          (i32.store8 (i32.const 8192) (i32.const 1))
          (if (i32.eq (i32.load8_u (local.get $err_ptr)) (i32.const 2))
            (then
              (i32.store (i32.const 8196) (i32.const 4144))
              (i32.store (i32.const 8200) (i32.const 7)))
            (else
              (i32.store (i32.const 8196) (i32.load (i32.add (local.get $err_ptr) (i32.const 4))))
              (i32.store (i32.const 8200) (i32.load (i32.add (local.get $err_ptr) (i32.const 8))))))
          (i32.const 8192))

        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))

        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $conn i32) (local $tx i32) (local $i i32) (local $off i32)
          (call $open (i32.const 4096) (i32.const 3) (i32.const 12288))
          (if (i32.ne (i32.load8_u (i32.const 12288)) (i32.const 0))
            (then (return (call $ret_sql_err (i32.const 12292)))))
          (local.set $conn (i32.load (i32.const 12292)))

          ;; method == "many": 16 Null params
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4160) (i32.const 4))
            (then
              (memory.fill (i32.const 16384) (i32.const 0) (i32.const 256))
              (call $conn_query (local.get $conn) (i32.const 4112) (i32.const 8) (i32.const 16384) (i32.const 16) (i32.const 12384))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12384)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12388)))))
              (return (call $ret_ok))))

          ;; method == "alias_text": 8 Text params all pointing at 20480 (1024 'A' bytes)
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4176) (i32.const 10))
            (then
              (memory.fill (i32.const 20480) (i32.const 65) (i32.const 1024))
              (local.set $i (i32.const 0))
              (block $done
                (loop $lp
                  (br_if $done (i32.ge_u (local.get $i) (i32.const 8)))
                  (local.set $off (i32.add (i32.const 16384) (i32.mul (local.get $i) (i32.const 16))))
                  (i32.store8 (local.get $off) (i32.const 4))
                  (i32.store (i32.add (local.get $off) (i32.const 8)) (i32.const 20480))
                  (i32.store (i32.add (local.get $off) (i32.const 12)) (i32.const 1024))
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br $lp)))
              (call $conn_query (local.get $conn) (i32.const 4112) (i32.const 8) (i32.const 16384) (i32.const 8) (i32.const 12384))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12384)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12388)))))
              (return (call $ret_ok))))

          ;; method == "tx_retry_commit": 1st commit fails, 2nd commit succeeds
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4192) (i32.const 15))
            (then
              (call $conn_begin (local.get $conn) (i32.const 12320))
              (local.set $tx (i32.load (i32.const 12324)))
              (call $tx_commit (local.get $tx) (i32.const 12416))
              (if (i32.eq (i32.load8_u (i32.const 12416)) (i32.const 0))
                (then (unreachable)))
              (call $tx_commit (local.get $tx) (i32.const 12416))
              (call $tx_drop (local.get $tx))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12416)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12420)))))
              (return (call $ret_ok))))

          ;; method == "tx_fail_commit_drop": 1st commit fails, then drop tx -> must auto-rollback
          (if (call $eq (local.get $mp) (local.get $ml) (i32.const 4224) (i32.const 19))
            (then
              (call $conn_begin (local.get $conn) (i32.const 12320))
              (local.set $tx (i32.load (i32.const 12324)))
              (call $tx_commit (local.get $tx) (i32.const 12416))
              (call $tx_drop (local.get $tx))
              (call $conn_drop (local.get $conn))
              (if (i32.ne (i32.load8_u (i32.const 12416)) (i32.const 0))
                (then (return (call $ret_sql_err (i32.const 12420)))))
              (return (call $ret_ok))))

          (call $conn_drop (local.get $conn))
          (call $ret_ok))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "s" (instance
          (export "open" (func $open-f))
          (export "conn_query" (func $conn-query-f))
          (export "conn_begin" (func $conn-begin-f))
          (export "tx_commit" (func $tx-commit-f))
          (export "conn_drop" (func $conn-drop-f))
          (export "tx_drop" (func $tx-drop-f))
        ))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("valid hardening cordis:sql WAT component")
}

#[tokio::test]
async fn wasi_sql_lazy_param_bounds_and_aliased_amplification_rejected_before_copy() {
  let backend = InMemorySqlBackend::new();
  let sql_store = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_params(4));
  let limits = WasmResourceLimits { max_payload_bytes: 2048, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_sql_store(sql_store).with_allowed_sql_databases(["app"]);

  let wasm = build_wasi_sql_hardening_component();
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sql-bounds", wasm).await.expect("mount sql-bounds");

  // 1. Excess param count rejected before lifting elements.
  let err = handle.call_service("sql", "many", Vec::new()).await.expect_err("16 params must exceed max_params=4");
  assert!(err.to_string().contains("exceeds maximum allowed"), "unexpected err: {err}");

  // 2. Aliased oversized text params (8 * 1024 = 8192B > max_payload_bytes=2048B) rejected before copying.
  let sql_store_wide = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_params(16));
  let loader_wide = permissive_loader(WasmResourceLimits { max_payload_bytes: 2048, ..WasmResourceLimits::default() }).with_sql_store(sql_store_wide).with_allowed_sql_databases(["app"]);
  let (fiber2, handle2) = mount_loaded(&ctx, &loader_wide, "sql-alias", build_wasi_sql_hardening_component()).await.expect("mount sql-alias");
  let err2 = handle2.call_service("sql", "alias_text", Vec::new()).await.expect_err("aliased 8KiB params must exceed 2KiB payload cap");
  assert!(err2.to_string().contains("exceeds maximum allowed"), "unexpected err: {err2}");

  // 3. Tight host heap budget rejects before lifting.
  let sql_store_heap = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_params(16));
  let loader_heap = permissive_loader(WasmResourceLimits { max_payload_bytes: 65_536, max_wasi_http_host_bytes: 2048, ..WasmResourceLimits::default() })
    .with_sql_store(sql_store_heap)
    .with_allowed_sql_databases(["app"]);
  let (fiber3, handle3) = mount_loaded(&ctx, &loader_heap, "sql-heap", build_wasi_sql_hardening_component()).await.expect("mount sql-heap");
  let err3 = handle3.call_service("sql", "alias_text", Vec::new()).await.expect_err("aliased 8KiB params must exceed 2KiB host heap budget");
  assert!(err3.to_string().contains("heap") || err3.to_string().contains("exceeds") || err3.to_string().contains("limit"), "unexpected err: {err3}");

  let _ = fiber.dispose().await;
  let _ = fiber2.dispose().await;
  let _ = fiber3.dispose().await;
}

#[tokio::test]
async fn wasi_sql_transaction_failed_commit_remains_retryable_and_auto_rolls_back_on_drop() {
  struct FlakyCommitBackend {
    fail_commits_remaining: AtomicUsize,
    commit_ok: AtomicUsize,
    rollback_count: AtomicUsize,
    next_id: AtomicUsize,
  }
  impl SqlBackend for FlakyCommitBackend {
    fn open<'a>(&'a self, _database: &'a str) -> SqlFuture<'a, String> {
      let id = format!("c-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      Box::pin(async move { Ok(id) })
    }
    fn close_connection<'a>(&'a self, _connection_id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
    fn query<'a>(&'a self, _connection_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      Box::pin(async { Ok(SqlRowSet::default()) })
    }
    fn execute<'a>(&'a self, _connection_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async { Ok(SqlExecuteResult::default()) })
    }
    fn begin<'a>(&'a self, _connection_id: &'a str) -> SqlFuture<'a, String> {
      let id = format!("tx-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      Box::pin(async move { Ok(id) })
    }
    fn tx_query<'a>(&'a self, _tx_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      Box::pin(async { Ok(SqlRowSet::default()) })
    }
    fn tx_execute<'a>(&'a self, _tx_id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async { Ok(SqlExecuteResult::default()) })
    }
    fn commit<'a>(&'a self, _tx_id: &'a str) -> SqlFuture<'a, ()> {
      let rem = self.fail_commits_remaining.load(Ordering::Acquire);
      if rem > 0 {
        self.fail_commits_remaining.fetch_sub(1, Ordering::AcqRel);
        Box::pin(async { Err(SqlError::Connection("transient commit failure".into())) })
      } else {
        self.commit_ok.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
      }
    }
    fn rollback<'a>(&'a self, _tx_id: &'a str) -> SqlFuture<'a, ()> {
      self.rollback_count.fetch_add(1, Ordering::AcqRel);
      Box::pin(async { Ok(()) })
    }
  }

  let backend = Arc::new(FlakyCommitBackend { fail_commits_remaining: AtomicUsize::new(1), commit_ok: AtomicUsize::new(0), rollback_count: AtomicUsize::new(0), next_id: AtomicUsize::new(1) });
  let store = SqlStore::new(Arc::clone(&backend) as Arc<dyn SqlBackend>);
  let loader = permissive_loader(WasmResourceLimits::default()).with_sql_store(store).with_allowed_sql_databases(["app"]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sql-flaky", build_wasi_sql_hardening_component()).await.expect("mount sql-flaky");

  // 1. First commit fails transiently; second commit succeeds because entry.finished was NOT prematurely set.
  let ok = handle.call_service("sql", "tx_retry_commit", Vec::new()).await.expect("retry commit must succeed");
  assert_eq!(ok, b"ok");
  assert_eq!(backend.commit_ok.load(Ordering::Acquire), 1);
  assert_eq!(backend.rollback_count.load(Ordering::Acquire), 0);

  // 2. When commit fails and guest drops tx without retrying, Drop must auto-rollback.
  backend.fail_commits_remaining.store(1, Ordering::Release);
  let err = handle.call_service("sql", "tx_fail_commit_drop", Vec::new()).await.expect_err("failed commit returns error");
  assert!(err.to_string().contains("transient commit failure"), "unexpected err: {err}");
  tokio::task::yield_now().await;
  assert_eq!(backend.rollback_count.load(Ordering::Acquire), 1);

  let _ = fiber.dispose().await;
}

#[test]
fn wasi_sql_non_tokio_drop_and_single_deadline_under_semaphore_contention() {
  let backend = InMemorySqlBackend::new();
  let store = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_concurrent_queries(1).with_query_timeout_ms(25));

  // 1. Single-deadline timeout under semaphore contention: holding the single permit causes a second
  //    query to time out within a single deadline window (not 2x).
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  rt.block_on(async {
    let conn1 = store.open("app").await.expect("open 1");
    let conn2 = store.open("app").await.expect("open 2");
    let store1 = store.clone();
    let store2 = store.clone();
    let c1 = conn1.clone();
    let c2 = conn2.clone();
    let h1 = tokio::spawn(async move { store1.query(&c1, "SELECT_HANG", &[]).await });
    tokio::task::yield_now().await;
    let t0 = std::time::Instant::now();
    let res2 = store2.query(&c2, "SELECT_BY_NAME", &[SqlValue::Text("alice".into())]).await;
    let elapsed = t0.elapsed();
    assert_eq!(res2, Err(SqlError::Timeout));
    assert!(elapsed < std::time::Duration::from_millis(200), "single deadline should not double-wait: {elapsed:?}");
    let _ = h1.await;
  });

  // 2. Dropping a loaded component / store outside any Tokio runtime (and after runtime shutdown) must not panic.
  let loader = permissive_loader(WasmResourceLimits::default()).with_sql_store(store.clone()).with_allowed_sql_databases(["app"]);
  let wasm = build_wasi_sql_component();
  let (ctx, fiber, handle) = rt.block_on(async {
    let ctx = Context::new();
    let (fiber, handle) = mount_loaded(&ctx, &loader, "sql-drop-rt", wasm).await.expect("mount");
    let _ = handle.call_service("sql", "exec_query", Vec::new()).await.expect("exec_query");
    (ctx, fiber, handle)
  });
  drop(rt);
  std::thread::spawn(move || {
    drop(handle);
    drop(fiber);
    drop(ctx);
  })
  .join()
  .expect("dropping SQL handles on non-Tokio thread after runtime shutdown must not panic");
}

#[tokio::test]
async fn wasi_sql_database_name_hardening_manifest_validation_and_param_byte_limit() {
  // 1. validate_sql_database_name rejects '.', '..', leading '.', '..' substrings, path separators, URIs, and oversized names.
  for valid in ["app", "analytics.v1", "db_main-01", "a.b.c"] {
    assert!(validate_sql_database_name(valid).is_ok(), "expected valid sql db name {valid:?}");
  }
  let oversized = "a".repeat(cordis_package_wasm::DEFAULT_MAX_SQL_DB_NAME_BYTES + 1);
  for invalid in ["", ".", "..", ".hidden", ".env", "a..b", "..a", "a..", "a/b", "a\\b", "postgres://user:pass@host/db", "file:test.db", oversized.as_str()] {
    assert!(validate_sql_database_name(invalid).is_err(), "expected invalid sql db name {invalid:?}");
    let manifest = WasmPluginManifest::new("sql-bad").with_allowed_sql_databases([invalid]);
    let err = manifest.validate().expect_err(&format!("manifest must reject invalid sql db {invalid:?}")).to_string();
    assert!(err.contains("allowed_sql_databases"), "unexpected manifest error for {invalid:?}: {err}");
  }

  // 2. SqlStore parameter byte limit is enforced via max_param_bytes independently of max_result_bytes.
  let backend = InMemorySqlBackend::new();
  let small_result_wide_params = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_result_bytes(64).with_max_param_bytes(128));
  let conn1 = small_result_wide_params.open("app").await.expect("open app");
  let payload_96 = "x".repeat(96);
  let exec_ok = small_result_wide_params.execute(&conn1, "INSERT", &[SqlValue::Text(payload_96), SqlValue::S64(1)]).await;
  assert!(exec_ok.is_ok(), "96-byte param must pass when max_param_bytes=128 even if max_result_bytes=64: {exec_ok:?}");

  let wide_result_small_params = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_result_bytes(4 * 1024 * 1024).with_max_param_bytes(64));
  let conn2 = wide_result_small_params.open("app").await.expect("open app 2");
  let payload_96_over = "y".repeat(96);
  let err = wide_result_small_params.execute(&conn2, "INSERT", &[SqlValue::Text(payload_96_over), SqlValue::S64(2)]).await.expect_err("96-byte param must exceed max_param_bytes=64");
  assert!(matches!(err, SqlError::LimitExceeded(ref m) if m.contains("sql parameters")), "unexpected param limit error: {err:?}");
}

#[tokio::test]
async fn wasi_sql_host_heap_budget_enforced_for_query_results_and_released_after_call() {
  let backend = InMemorySqlBackend::new();
  // Set max_result_bytes generously (64KiB) so the tight host_heap_budget (1024B) is what enforces the limit.
  let store = SqlStore::with_quotas(Arc::clone(&backend) as Arc<dyn SqlBackend>, SqlQuotaConfig::default().with_max_result_bytes(64 * 1024));
  let limits = WasmResourceLimits { max_wasi_http_host_bytes: 1024, ..Default::default() };
  let loader = permissive_loader(limits).with_sql_store(store).with_allowed_sql_databases(["app"]);
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "sql-heap-budget", build_wasi_sql_component()).await.expect("mount sql component");

  // SELECT_OVERSIZED_BYTES returns a 4096-byte blob row, which must be rejected by the 1024-byte host heap budget.
  let err = handle.call_service("sql", "query", b"SELECT_OVERSIZED_BYTES".to_vec()).await.expect_err("4096B row set must exceed 1024B host heap budget").to_string();
  assert!(err.contains("host heap budget") || err.contains("limit"), "unexpected sql host heap error: {err}");

  // Normal execute + query within budget must succeed, and lowering reservation must be released across subsequent calls.
  let ok = handle.call_service("sql", "exec_query", Vec::new()).await.expect("exec_query within budget must succeed");
  assert_eq!(ok, b"ok");
  for _ in 0..8 {
    let q = handle.call_service("sql", "query", b"SELECT_TOO_MANY_ROWS".to_vec()).await.expect("repeated query must not see leaked reservation");
    assert_eq!(q, b"ok");
  }
  let _ = fiber.dispose().await;
}
