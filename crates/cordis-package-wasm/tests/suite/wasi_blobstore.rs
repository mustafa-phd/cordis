//! Real compiled WASI blobstore (`wasi:blobstore/{types,container,blobstore}@0.2.0-draft`) component tests.
use crate::common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, TempDir, default_loader, mem_mod_wat, mount_loaded, permissive_loader};
use cordis_core::{Context, Fiber};
use cordis_package_wasm::{
  BlobBackend, BlobContainerMetadata, BlobObjectMetadata, BlobQuotaConfig, BlobReadStream, BlobStore, BlobWriteStream, FsBlobBackend, MemoryBlobBackend, WasmCapabilityCeilingPolicy,
  WasmCapabilitySet, WasmHostError, WasmPluginHandle, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmRpcCallerContext, validate_blob_name,
};
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

async fn load_blob_handle(loader: &WasmPluginLoader, name: &str, wasm: Vec<u8>) -> Result<(Context, Fiber, WasmPluginHandle), WasmHostError> {
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, loader, name, wasm).await?;
  Ok((ctx, fiber, handle))
}

fn enc_pair(a: &str, b: &str) -> Vec<u8> {
  let mut out = Vec::with_capacity(2 + a.len() + b.len());
  out.push(a.len() as u8);
  out.extend_from_slice(a.as_bytes());
  out.push(b.len() as u8);
  out.extend_from_slice(b.as_bytes());
  out
}

fn enc_put(c: &str, o: &str, data: &[u8]) -> Vec<u8> {
  let mut out = enc_pair(c, o);
  out.extend_from_slice(data);
  out
}

fn enc_range(c: &str, o: &str, start: u64, end: u64) -> Vec<u8> {
  let mut out = enc_pair(c, o);
  out.extend_from_slice(&start.to_le_bytes());
  out.extend_from_slice(&end.to_le_bytes());
  out
}

fn enc_quad(sc: &str, so: &str, dc: &str, do_: &str) -> Vec<u8> {
  let mut out = enc_pair(sc, so);
  out.extend_from_slice(&enc_pair(dc, do_));
  out
}

/// Builds a real `cordis:plugin/guest@1.0.0` component importing `wasi:io/streams@0.2.0`
/// and `wasi:blobstore/{types,container,blobstore}@0.2.0-draft`.
fn build_wasi_blobstore_component() -> Vec<u8> {
  let mem = mem_mod_wat(40, 131072, "");
  let wat = format!(
    r#"(component
      (import "wasi:io/error@0.2.0" (instance $io-err
        (export "error" (type $err (sub resource)))
        (export "[method]error.to-debug-string" (func (param "self" (borrow $err)) (result string)))
      ))
      (alias export $io-err "error" (type $io-err-ty))
      (alias export $io-err "[method]error.to-debug-string" (func $f-io-edbg))
      (import "wasi:io/streams@0.2.0" (instance $io-streams
        (alias outer 1 $io-err-ty (type $e-outer))
        (export "error" (type $e (eq $e-outer)))
        (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
        (export "stream-error" (type $se (eq $se-def)))
        (export "input-stream" (type $in (sub resource)))
        (export "output-stream" (type $out (sub resource)))
        (export "[method]input-stream.blocking-read" (func (param "self" (borrow $in)) (param "len" u64) (result (result (list u8) (error $se)))))
        (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $out)) (param "contents" (list u8)) (result (result (error $se)))))
      ))
      (alias export $io-streams "input-stream" (type $in-ty))
      (alias export $io-streams "output-stream" (type $out-ty))
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (alias outer 1 $in-ty (type $in-outer))
        (export "input-stream" (type $in-s (eq $in-outer)))
        (alias outer 1 $out-ty (type $out-outer))
        (export "output-stream" (type $out-s (eq $out-outer)))
        (type $cm-def (record (field "name" string) (field "created-at" u64)))
        (export "container-metadata" (type $cm (eq $cm-def)))
        (type $om-def (record (field "name" string) (field "container" string) (field "created-at" u64) (field "size" u64)))
        (export "object-metadata" (type $om (eq $om-def)))
        (type $oid-def (record (field "container" string) (field "object" string)))
        (export "object-id" (type $oid (eq $oid-def)))
        (export "outgoing-value" (type $ov (sub resource)))
        (export "incoming-value" (type $iv (sub resource)))
        (export "[static]outgoing-value.new-outgoing-value" (func (result (own $ov))))
        (export "[method]outgoing-value.outgoing-value-write-body" (func (param "self" (borrow $ov)) (result (result (own $out-s)))))
        (export "[static]outgoing-value.finish" (func (param "this" (own $ov)) (result (result (error string)))))
        (export "[static]incoming-value.incoming-value-consume-sync" (func (param "this" (own $iv)) (result (result (list u8) (error string)))))
        (export "[static]incoming-value.incoming-value-consume-async" (func (param "this" (own $iv)) (result (result (own $in-s) (error string)))))
        (export "[method]incoming-value.size" (func (param "self" (borrow $iv)) (result u64)))
      ))
      (alias export $bs-types "container-metadata" (type $cm-ty))
      (alias export $bs-types "object-metadata" (type $om-ty))
      (alias export $bs-types "object-id" (type $oid-ty))
      (alias export $bs-types "outgoing-value" (type $ov-ty))
      (alias export $bs-types "incoming-value" (type $iv-ty))
      (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
        (alias outer 1 $cm-ty (type $cm-o))
        (export "container-metadata" (type $cm (eq $cm-o)))
        (alias outer 1 $om-ty (type $om-o))
        (export "object-metadata" (type $om (eq $om-o)))
        (alias outer 1 $ov-ty (type $ov-o))
        (export "outgoing-value" (type $ov (eq $ov-o)))
        (alias outer 1 $iv-ty (type $iv-o))
        (export "incoming-value" (type $iv (eq $iv-o)))
        (export "container" (type $c (sub resource)))
        (export "stream-object-names" (type $son (sub resource)))
        (export "[method]container.name" (func (param "self" (borrow $c)) (result (result string (error string)))))
        (export "[method]container.info" (func (param "self" (borrow $c)) (result (result $cm (error string)))))
        (export "[method]container.get-data" (func (param "self" (borrow $c)) (param "name" string) (param "start" u64) (param "end" u64) (result (result (own $iv) (error string)))))
        (export "[method]container.write-data" (func (param "self" (borrow $c)) (param "name" string) (param "data" (borrow $ov)) (result (result (error string)))))
        (export "[method]container.list-objects" (func (param "self" (borrow $c)) (result (result (own $son) (error string)))))
        (export "[method]container.delete-object" (func (param "self" (borrow $c)) (param "name" string) (result (result (error string)))))
        (export "[method]container.delete-objects" (func (param "self" (borrow $c)) (param "names" (list string)) (result (result (error string)))))
        (export "[method]container.has-object" (func (param "self" (borrow $c)) (param "name" string) (result (result bool (error string)))))
        (export "[method]container.object-info" (func (param "self" (borrow $c)) (param "name" string) (result (result $om (error string)))))
        (export "[method]container.clear" (func (param "self" (borrow $c)) (result (result (error string)))))
        (export "[method]stream-object-names.read-stream-object-names" (func (param "self" (borrow $son)) (param "len" u64) (result (result (tuple (list string) bool) (error string)))))
        (export "[method]stream-object-names.skip-stream-object-names" (func (param "self" (borrow $son)) (param "num" u64) (result (result (tuple u64 bool) (error string)))))
      ))
      (alias export $bs-cont "container" (type $c-ty))
      (alias export $bs-cont "stream-object-names" (type $son-ty))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (alias outer 1 $c-ty (type $c-o))
        (export "container" (type $c (eq $c-o)))
        (alias outer 1 $oid-ty (type $oid-o))
        (export "object-id" (type $oid (eq $oid-o)))
        (export "create-container" (func (param "name" string) (result (result (own $c) (error string)))))
        (export "get-container" (func (param "name" string) (result (result (own $c) (error string)))))
        (export "delete-container" (func (param "name" string) (result (result (error string)))))
        (export "container-exists" (func (param "name" string) (result (result bool (error string)))))
        (export "copy-object" (func (param "src" $oid) (param "dest" $oid) (result (result (error string)))))
        (export "move-object" (func (param "src" $oid) (param "dest" $oid) (result (result (error string)))))
      ))
      (alias export $io-streams "[method]input-stream.blocking-read" (func $f-in-read))
      (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $f-out-write))
      (alias export $bs-types "[static]outgoing-value.new-outgoing-value" (func $f-ov-new))
      (alias export $bs-types "[method]outgoing-value.outgoing-value-write-body" (func $f-ov-body))
      (alias export $bs-types "[static]outgoing-value.finish" (func $f-ov-fin))
      (alias export $bs-types "[static]incoming-value.incoming-value-consume-sync" (func $f-iv-sync))
      (alias export $bs-types "[static]incoming-value.incoming-value-consume-async" (func $f-iv-async))
      (alias export $bs-types "[method]incoming-value.size" (func $f-iv-size))
      (alias export $bs-cont "[method]container.name" (func $f-c-name))
      (alias export $bs-cont "[method]container.info" (func $f-c-info))
      (alias export $bs-cont "[method]container.get-data" (func $f-c-get))
      (alias export $bs-cont "[method]container.write-data" (func $f-c-write))
      (alias export $bs-cont "[method]container.list-objects" (func $f-c-list))
      (alias export $bs-cont "[method]container.delete-object" (func $f-c-del))
      (alias export $bs-cont "[method]container.delete-objects" (func $f-c-dels))
      (alias export $bs-cont "[method]container.has-object" (func $f-c-has))
      (alias export $bs-cont "[method]container.object-info" (func $f-c-oinfo))
      (alias export $bs-cont "[method]container.clear" (func $f-c-clear))
      (alias export $bs-cont "[method]stream-object-names.read-stream-object-names" (func $f-son-read))
      (alias export $bs-cont "[method]stream-object-names.skip-stream-object-names" (func $f-son-skip))
      (alias export $bs "create-container" (func $f-create))
      (alias export $bs "get-container" (func $f-get))
      (alias export $bs "delete-container" (func $f-delc))
      (alias export $bs "container-exists" (func $f-exists))
      (alias export $bs "copy-object" (func $f-copy))
      (alias export $bs "move-object" (func $f-move))
      {mem}
      (core func $c-in-read (canon lower (func $f-in-read) (memory $memory) (realloc $realloc)))
      (core func $c-out-write (canon lower (func $f-out-write) (memory $memory) (realloc $realloc)))
      (core func $c-in-drop (canon resource.drop $in-ty))
      (core func $c-out-drop (canon resource.drop $out-ty))
      (core func $c-io-edrop (canon resource.drop $io-err-ty))
      (core func $c-io-edbg (canon lower (func $f-io-edbg) (memory $memory) (realloc $realloc)))
      (core func $c-ov-new (canon lower (func $f-ov-new)))
      (core func $c-ov-body (canon lower (func $f-ov-body) (memory $memory)))
      (core func $c-ov-fin (canon lower (func $f-ov-fin) (memory $memory) (realloc $realloc)))
      (core func $c-ov-drop (canon resource.drop $ov-ty))
      (core func $c-iv-sync (canon lower (func $f-iv-sync) (memory $memory) (realloc $realloc)))
      (core func $c-iv-async (canon lower (func $f-iv-async) (memory $memory) (realloc $realloc)))
      (core func $c-iv-size (canon lower (func $f-iv-size)))
      (core func $c-c-name (canon lower (func $f-c-name) (memory $memory) (realloc $realloc)))
      (core func $c-c-info (canon lower (func $f-c-info) (memory $memory) (realloc $realloc)))
      (core func $c-c-get (canon lower (func $f-c-get) (memory $memory) (realloc $realloc)))
      (core func $c-c-write (canon lower (func $f-c-write) (memory $memory) (realloc $realloc)))
      (core func $c-c-list (canon lower (func $f-c-list) (memory $memory) (realloc $realloc)))
      (core func $c-c-del (canon lower (func $f-c-del) (memory $memory) (realloc $realloc)))
      (core func $c-c-dels (canon lower (func $f-c-dels) (memory $memory) (realloc $realloc)))
      (core func $c-c-has (canon lower (func $f-c-has) (memory $memory) (realloc $realloc)))
      (core func $c-c-oinfo (canon lower (func $f-c-oinfo) (memory $memory) (realloc $realloc)))
      (core func $c-c-clear (canon lower (func $f-c-clear) (memory $memory) (realloc $realloc)))
      (core func $c-c-drop (canon resource.drop $c-ty))
      (core func $c-son-read (canon lower (func $f-son-read) (memory $memory) (realloc $realloc)))
      (core func $c-son-skip (canon lower (func $f-son-skip) (memory $memory) (realloc $realloc)))
      (core func $c-son-drop (canon resource.drop $son-ty))
      (core func $c-create (canon lower (func $f-create) (memory $memory) (realloc $realloc)))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
      (core func $c-delc (canon lower (func $f-delc) (memory $memory) (realloc $realloc)))
      (core func $c-exists (canon lower (func $f-exists) (memory $memory) (realloc $realloc)))
      (core func $c-copy (canon lower (func $f-copy) (memory $memory) (realloc $realloc)))
      (core func $c-move (canon lower (func $f-move) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 40))
        (import "env" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "env" "in-read" (func $in-read (param i32 i64 i32)))
        (import "env" "out-write" (func $out-write (param i32 i32 i32 i32)))
        (import "env" "in-drop" (func $in-drop (param i32)))
        (import "env" "out-drop" (func $out-drop (param i32)))
        (import "env" "io-edrop" (func $io-edrop (param i32)))
        (import "env" "io-edbg" (func $io-edbg (param i32 i32)))
        (import "env" "ov-new" (func $ov-new (result i32)))
        (import "env" "ov-body" (func $ov-body (param i32 i32)))
        (import "env" "ov-fin" (func $ov-fin (param i32 i32)))
        (import "env" "ov-drop" (func $ov-drop (param i32)))
        (import "env" "iv-sync" (func $iv-sync (param i32 i32)))
        (import "env" "iv-async" (func $iv-async (param i32 i32)))
        (import "env" "iv-size" (func $iv-size (param i32) (result i64)))
        (import "env" "c-name" (func $c-name (param i32 i32)))
        (import "env" "c-info" (func $c-info (param i32 i32)))
        (import "env" "c-get" (func $c-get (param i32 i32 i32 i64 i64 i32)))
        (import "env" "c-write" (func $c-write (param i32 i32 i32 i32 i32)))
        (import "env" "c-list" (func $c-list (param i32 i32)))
        (import "env" "c-del" (func $c-del (param i32 i32 i32 i32)))
        (import "env" "c-dels" (func $c-dels (param i32 i32 i32 i32)))
        (import "env" "c-has" (func $c-has (param i32 i32 i32 i32)))
        (import "env" "c-oinfo" (func $c-oinfo (param i32 i32 i32 i32)))
        (import "env" "c-clear" (func $c-clear (param i32 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "son-read" (func $son-read (param i32 i64 i32)))
        (import "env" "son-skip" (func $son-skip (param i32 i64 i32)))
        (import "env" "son-drop" (func $son-drop (param i32)))
        (import "env" "create" (func $create (param i32 i32 i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (import "env" "delc" (func $delc (param i32 i32 i32)))
        (import "env" "exists" (func $exists (param i32 i32 i32)))
        (import "env" "copy" (func $copy (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "env" "move" (func $move (param i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func $ret (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256)
        )
        (func $ret-err (param $rp i32) (param $rl i32) (result i32)
          (local $out i32)
          (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $rl) (i32.const 1))))
          (i32.store8 (local.get $out) (i32.const 1))
          (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $rp) (local.get $rl))
          (call $ret (local.get $out) (i32.add (local.get $rl) (i32.const 1)))
        )
        (func $ret-ok0 (result i32)
          (i32.store8 (i32.const 2048) (i32.const 0))
          (call $ret (i32.const 2048) (i32.const 1))
        )
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $pp i32) (param $pl i32) (result i32)
          (local $m0 i32) (local $m1 i32) (local $c i32) (local $ov i32) (local $os i32) (local $iv i32) (local $is i32) (local $son i32)
          (local $cl i32) (local $cp i32) (local $ol i32) (local $op i32) (local $dp i32) (local $dl i32)
          (local $cl2 i32) (local $cp2 i32) (local $ol2 i32) (local $op2 i32)
          (local $out i32) (local $pos i32) (local $i i32) (local $n i32) (local $pages i32) (local $count i32) (local $skipped i32)
          (local $start i64) (local $end i64) (local $sz i64) (local $total i64) (local $xor i32) (local $bp i32) (local $bl i32)
          (local.set $m0 (i32.load8_u (local.get $mp)))
          (local.set $m1 (i32.load8_u (i32.add (local.get $mp) (i32.const 1))))
          ;; "create" (ml=6, m0='c', m1='r')
          (if (i32.and (i32.eq (local.get $ml) (i32.const 6)) (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $m1) (i32.const 114)))) (then
            (call $create (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (call $c-info (local.get $c) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (call $c-drop (local.get $c))
              (return (call $ret-err (i32.load (i32.const 520)) (i32.load (i32.const 524))))
            ))
            (call $c-name (local.get $c) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $bp (i32.load (i32.const 516)))
            (local.set $bl (i32.load (i32.const 520)))
            (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $bl) (i32.const 1))))
            (i32.store8 (local.get $out) (i32.const 0))
            (memory.copy (i32.add (local.get $out) (i32.const 1)) (local.get $bp) (local.get $bl))
            (return (call $ret (local.get $out) (i32.add (local.get $bl) (i32.const 1))))
          ))
          ;; "exists" (ml=6, m0='e')
          (if (i32.and (i32.eq (local.get $ml) (i32.const 6)) (i32.eq (local.get $m0) (i32.const 101))) (then
            (call $exists (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 516)))
            (return (call $ret (i32.const 2048) (i32.const 2)))
          ))
          ;; "delete_c" (ml=8, m0='d', m1='e')
          (if (i32.and (i32.eq (local.get $ml) (i32.const 8)) (i32.and (i32.eq (local.get $m0) (i32.const 100)) (i32.eq (local.get $m1) (i32.const 101)))) (then
            (call $delc (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (return (call $ret-ok0))
          ))
          ;; "clear" (ml=5, m0='c', m1='l')
          (if (i32.and (i32.eq (local.get $ml) (i32.const 5)) (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $m1) (i32.const 108)))) (then
            (call $get (local.get $pp) (local.get $pl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (call $c-clear (local.get $c) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (return (call $ret-ok0))
          ))
          ;; "put" (ml=3) / "put_pre" (ml=7) / "put_abort" (ml=9) / "put_stream_mb" (ml=13)
          (if (i32.eq (local.get $m0) (i32.const 112)) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $ol (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
            (local.set $op (i32.add (i32.add (local.get $cp) (local.get $cl)) (i32.const 1)))
            (local.set $dp (i32.add (local.get $op) (local.get $ol)))
            (local.set $dl (i32.sub (local.get $pl) (i32.sub (local.get $dp) (local.get $pp))))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (local.set $ov (call $ov-new))
            ;; If ml==7 ("put_pre"): write body BEFORE write-data
            (if (i32.eq (local.get $ml) (i32.const 7)) (then
              (call $ov-body (local.get $ov) (i32.const 512))
              (local.set $os (i32.load (i32.const 516)))
              (call $out-write (local.get $os) (local.get $dp) (local.get $dl) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
                (call $out-drop (local.get $os)) (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
                (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1)))
              ))
              (call $out-drop (local.get $os))
              (call $c-write (local.get $c) (local.get $op) (local.get $ol) (local.get $ov) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
                (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
              ))
              (call $ov-fin (local.get $ov) (i32.const 512))
              (call $c-drop (local.get $c))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
              ))
              (return (call $ret-ok0))
            ))
            ;; Otherwise: write-data FIRST, then open body stream
            (call $c-write (local.get $c) (local.get $op) (local.get $ol) (local.get $ov) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (call $ov-body (local.get $ov) (i32.const 512))
            (local.set $os (i32.load (i32.const 516)))
            (if (i32.eq (local.get $ml) (i32.const 13)) (then
              ;; "put_stream_mb": write chunk_count(u16 LE) * 4096 bytes filled with fill_byte
              (local.set $n (i32.load16_u align=1 (local.get $dp)))
              (memory.fill (i32.const 65536) (i32.load8_u (i32.add (local.get $dp) (i32.const 2))) (i32.const 4096))
              (local.set $i (i32.const 0))
              (block $sdone (loop $slp
                (br_if $sdone (i32.ge_u (local.get $i) (local.get $n)))
                (call $out-write (local.get $os) (i32.const 65536) (i32.const 4096) (i32.const 512))
                (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                  (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
                  (call $out-drop (local.get $os)) (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
                  (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1)))
                ))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $slp)
              ))
            ) (else
              (call $out-write (local.get $os) (local.get $dp) (local.get $dl) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (if (i32.eqz (i32.load8_u (i32.const 516))) (then
                  (call $io-edbg (i32.load (i32.const 520)) (i32.const 640))
                  (call $io-edrop (i32.load (i32.const 520)))
                  (call $out-drop (local.get $os)) (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
                  (return (call $ret-err (i32.load (i32.const 640)) (i32.load (i32.const 644))))
                ))
                (call $out-drop (local.get $os)) (call $ov-drop (local.get $ov)) (call $c-drop (local.get $c))
                (i32.store8 (i32.const 2048) (i32.const 1)) (return (call $ret (i32.const 2048) (i32.const 1)))
              ))
            ))
            (call $out-drop (local.get $os))
            (if (i32.eq (local.get $ml) (i32.const 9)) (then
              ;; "put_abort": drop outgoing-value WITHOUT finish
              (call $ov-drop (local.get $ov))
              (call $c-drop (local.get $c))
              (return (call $ret-ok0))
            ))
            (call $ov-fin (local.get $ov) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (return (call $ret-ok0))
          ))
          ;; "get_sync" (ml=8, m0='g') / "get_async" (ml=9, m0='g')
          (if (i32.eq (local.get $m0) (i32.const 103)) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $ol (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
            (local.set $op (i32.add (i32.add (local.get $cp) (local.get $cl)) (i32.const 1)))
            (local.set $dp (i32.add (local.get $op) (local.get $ol)))
            (local.set $start (i64.load (local.get $dp)))
            (local.set $end (i64.load (i32.add (local.get $dp) (i32.const 8))))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (call $c-get (local.get $c) (local.get $op) (local.get $ol) (local.get $start) (local.get $end) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $iv (i32.load (i32.const 516)))
            (local.set $sz (call $iv-size (local.get $iv)))
            (if (i32.eq (local.get $ml) (i32.const 8)) (then
              (call $iv-sync (local.get $iv) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
              ))
              (local.set $bp (i32.load (i32.const 516)))
              (local.set $bl (i32.load (i32.const 520)))
              (local.set $out (call $realloc (i32.const 0) (i32.const 0) (i32.const 1) (i32.add (local.get $bl) (i32.const 9))))
              (i32.store8 (local.get $out) (i32.const 0))
              (i64.store align=1 (i32.add (local.get $out) (i32.const 1)) (local.get $sz))
              (memory.copy (i32.add (local.get $out) (i32.const 9)) (local.get $bp) (local.get $bl))
              (return (call $ret (local.get $out) (i32.add (local.get $bl) (i32.const 9))))
            ))
            (call $iv-async (local.get $iv) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $is (i32.load (i32.const 516)))
            (local.set $total (i64.const 0))
            (local.set $xor (i32.const 0))
            (block $rdone (loop $rlp
              (call $in-read (local.get $is) (i64.const 32768) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                ;; stream-error: 0 = last-operation-failed, 1 = closed
                (if (i32.eq (i32.load8_u (i32.const 516)) (i32.const 1)) (then (br $rdone)))
                (call $io-edrop (i32.load (i32.const 520)))
                (call $in-drop (local.get $is))
                (i32.store8 (i32.const 2048) (i32.const 1))
                (return (call $ret (i32.const 2048) (i32.const 1)))
              ))
              (local.set $bp (i32.load (i32.const 516)))
              (local.set $bl (i32.load (i32.const 520)))
              (local.set $total (i64.add (local.get $total) (i64.extend_i32_u (local.get $bl))))
              (local.set $i (i32.const 0))
              (block $xdone (loop $xlp
                (br_if $xdone (i32.ge_u (local.get $i) (local.get $bl)))
                (local.set $xor (i32.xor (local.get $xor) (i32.load8_u (i32.add (local.get $bp) (local.get $i)))))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $xlp)
              ))
              (br $rlp)
            ))
            (call $in-drop (local.get $is))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (i64.store align=1 (i32.const 2049) (local.get $total))
            (i32.store8 (i32.const 2057) (local.get $xor))
            (return (call $ret (i32.const 2048) (i32.const 10)))
          ))
          ;; "list" (ml=4, m0='l', m1='i')
          (if (i32.and (i32.eq (local.get $ml) (i32.const 4)) (i32.and (i32.eq (local.get $m0) (i32.const 108)) (i32.eq (local.get $m1) (i32.const 105)))) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $dp (i32.add (local.get $cp) (local.get $cl)))
            (local.set $skipped (i32.load8_u (local.get $dp)))
            (local.set $n (i32.load8_u (i32.add (local.get $dp) (i32.const 1))))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (call $c-list (local.get $c) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $son (i32.load (i32.const 516)))
            (if (i32.gt_u (local.get $skipped) (i32.const 0)) (then
              (call $son-skip (local.get $son) (i64.extend_i32_u (local.get $skipped)) (i32.const 512))
              (local.set $skipped (i32.wrap_i64 (i64.load (i32.const 520))))
            ))
            (local.set $pos (i32.const 2052))
            (local.set $pages (i32.const 0))
            (local.set $count (i32.const 0))
            (block $ldone (loop $llp
              (call $son-read (local.get $son) (i64.extend_i32_u (local.get $n)) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (call $son-drop (local.get $son))
                (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
              ))
              (local.set $pages (i32.add (local.get $pages) (i32.const 1)))
              (local.set $bp (i32.load (i32.const 516)))
              (local.set $bl (i32.load (i32.const 520)))
              (local.set $i (i32.const 0))
              (block $id (loop $il
                (br_if $id (i32.ge_u (local.get $i) (local.get $bl)))
                (local.set $op (i32.load (i32.add (local.get $bp) (i32.mul (local.get $i) (i32.const 8)))))
                (local.set $ol (i32.load (i32.add (local.get $bp) (i32.add (i32.mul (local.get $i) (i32.const 8)) (i32.const 4)))))
                (i32.store8 (local.get $pos) (local.get $ol))
                (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
                (memory.copy (local.get $pos) (local.get $op) (local.get $ol))
                (local.set $pos (i32.add (local.get $pos) (local.get $ol)))
                (local.set $count (i32.add (local.get $count) (i32.const 1)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $il)
              ))
              (br_if $ldone (i32.ne (i32.load8_u (i32.const 524)) (i32.const 0)))
              (br $llp)
            ))
            (call $son-drop (local.get $son))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (i32.store8 (i32.const 2049) (local.get $skipped))
            (i32.store8 (i32.const 2050) (local.get $pages))
            (i32.store8 (i32.const 2051) (local.get $count))
            (return (call $ret (i32.const 2048) (i32.sub (local.get $pos) (i32.const 2048))))
          ))
          ;; "has_info" (ml=8, m0='h')
          (if (i32.eq (local.get $m0) (i32.const 104)) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $ol (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
            (local.set $op (i32.add (i32.add (local.get $cp) (local.get $cl)) (i32.const 1)))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (call $c-has (local.get $c) (local.get $op) (local.get $ol) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (call $c-drop (local.get $c))
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $n (i32.load8_u (i32.const 516)))
            (local.set $sz (i64.const 0))
            (if (i32.ne (local.get $n) (i32.const 0)) (then
              (call $c-oinfo (local.get $c) (local.get $op) (local.get $ol) (i32.const 512))
              (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
                (call $c-drop (local.get $c))
                (return (call $ret-err (i32.load (i32.const 520)) (i32.load (i32.const 524))))
              ))
              ;; result<object-metadata, string>: tag@512 (align 8), payload@520: name(8), container(8), created_at(8), size(8) -> size@544
              (local.set $sz (i64.load (i32.const 544)))
            ))
            (call $c-drop (local.get $c))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (i32.store8 (i32.const 2049) (local.get $n))
            (i64.store align=1 (i32.const 2050) (local.get $sz))
            (return (call $ret (i32.const 2048) (i32.const 10)))
          ))
          ;; "copy" (ml=4, m0='c', m1='o') / "move" (ml=4, m0='m')
          (if (i32.or (i32.and (i32.eq (local.get $m0) (i32.const 99)) (i32.eq (local.get $m1) (i32.const 111))) (i32.eq (local.get $m0) (i32.const 109))) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $ol (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
            (local.set $op (i32.add (i32.add (local.get $cp) (local.get $cl)) (i32.const 1)))
            (local.set $dp (i32.add (local.get $op) (local.get $ol)))
            (local.set $cl2 (i32.load8_u (local.get $dp)))
            (local.set $cp2 (i32.add (local.get $dp) (i32.const 1)))
            (local.set $ol2 (i32.load8_u (i32.add (local.get $cp2) (local.get $cl2))))
            (local.set $op2 (i32.add (i32.add (local.get $cp2) (local.get $cl2)) (i32.const 1)))
            (if (i32.eq (local.get $m0) (i32.const 99))
              (then (call $copy (local.get $cp) (local.get $cl) (local.get $op) (local.get $ol) (local.get $cp2) (local.get $cl2) (local.get $op2) (local.get $ol2) (i32.const 512)))
              (else (call $move (local.get $cp) (local.get $cl) (local.get $op) (local.get $ol) (local.get $cp2) (local.get $cl2) (local.get $op2) (local.get $ol2) (i32.const 512)))
            )
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (return (call $ret-ok0))
          ))
          ;; "del_obj" (ml=7) / "del_objs" (ml=8)
          (if (i32.eq (local.get $m0) (i32.const 100)) (then
            (local.set $cl (i32.load8_u (local.get $pp)))
            (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
            (local.set $ol (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
            (local.set $op (i32.add (i32.add (local.get $cp) (local.get $cl)) (i32.const 1)))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (local.set $c (i32.load (i32.const 516)))
            (if (i32.eq (local.get $ml) (i32.const 7)) (then
              (call $c-del (local.get $c) (local.get $op) (local.get $ol) (i32.const 512))
            ) (else
              (local.set $dp (i32.add (local.get $op) (local.get $ol)))
              (local.set $ol2 (i32.load8_u (local.get $dp)))
              (local.set $op2 (i32.add (local.get $dp) (i32.const 1)))
              (i32.store (i32.const 3072) (local.get $op))
              (i32.store (i32.const 3076) (local.get $ol))
              (i32.store (i32.const 3080) (local.get $op2))
              (i32.store (i32.const 3084) (local.get $ol2))
              (call $c-dels (local.get $c) (i32.const 3072) (i32.const 2) (i32.const 512))
            ))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (return (call $ret-ok0))
          ))
          ;; "leak" (ml=4, m0='l', m1='e')
          (local.set $cl (i32.load8_u (local.get $pp)))
          (local.set $cp (i32.add (local.get $pp) (i32.const 1)))
          (local.set $n (i32.load8_u (i32.add (local.get $cp) (local.get $cl))))
          (local.set $i (i32.const 0))
          (local.set $count (i32.const 0))
          (local.set $bl (i32.const 0))
          (block $kdone (loop $klp
            (br_if $kdone (i32.ge_u (local.get $i) (local.get $n)))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (local.set $count (i32.const 1))
              (local.set $bp (i32.load (i32.const 516)))
              (local.set $bl (i32.load (i32.const 520)))
              (memory.copy (i32.const 2050) (local.get $bp) (local.get $bl))
              (br $kdone)
            ))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $klp)
          ))
          (i32.store8 (i32.const 2048) (local.get $i))
          (i32.store8 (i32.const 2049) (local.get $count))
          (call $ret (i32.const 2048) (i32.add (i32.const 2) (local.get $bl)))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory)) (export "realloc" (func $realloc))
        (export "in-read" (func $c-in-read)) (export "out-write" (func $c-out-write))
        (export "in-drop" (func $c-in-drop)) (export "out-drop" (func $c-out-drop)) (export "io-edrop" (func $c-io-edrop)) (export "io-edbg" (func $c-io-edbg))
        (export "ov-new" (func $c-ov-new)) (export "ov-body" (func $c-ov-body)) (export "ov-fin" (func $c-ov-fin)) (export "ov-drop" (func $c-ov-drop))
        (export "iv-sync" (func $c-iv-sync)) (export "iv-async" (func $c-iv-async)) (export "iv-size" (func $c-iv-size))
        (export "c-name" (func $c-c-name)) (export "c-info" (func $c-c-info)) (export "c-get" (func $c-c-get)) (export "c-write" (func $c-c-write))
        (export "c-list" (func $c-c-list)) (export "c-del" (func $c-c-del)) (export "c-dels" (func $c-c-dels)) (export "c-has" (func $c-c-has))
        (export "c-oinfo" (func $c-c-oinfo)) (export "c-clear" (func $c-c-clear)) (export "c-drop" (func $c-c-drop))
        (export "son-read" (func $c-son-read)) (export "son-skip" (func $c-son-skip)) (export "son-drop" (func $c-son-drop))
        (export "create" (func $c-create)) (export "get" (func $c-get)) (export "delc" (func $c-delc))
        (export "exists" (func $c-exists)) (export "copy" (func $c-copy)) (export "move" (func $c-move))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  wat::parse_str(&wat).expect("parse wasi:blobstore component WAT")
}

async fn run_end_to_end_blobstore_suite(store: BlobStore, label: &str) {
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["alpha", "beta"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, &format!("blob-{label}"), build_wasi_blobstore_component()).await.unwrap();

  // 1. Container CRUD
  assert_eq!(handle.call_service("s", "exists", b"alpha".to_vec()).await.unwrap(), vec![0, 0], "{label}: alpha should not exist initially");
  let created = handle.call_service("s", "create", b"alpha".to_vec()).await.unwrap();
  assert_eq!(created[0], 0, "{label}: create alpha failed: {:?}", String::from_utf8_lossy(&created[1..]));
  assert_eq!(&created[1..], b"alpha");
  assert_eq!(handle.call_service("s", "exists", b"alpha".to_vec()).await.unwrap(), vec![0, 1]);
  let dup = handle.call_service("s", "create", b"alpha".to_vec()).await.unwrap();
  assert_eq!(dup[0], 1, "{label}: duplicate create should fail");
  assert_eq!(handle.call_service("s", "create", b"beta".to_vec()).await.unwrap()[0], 0);

  // 2. Streaming write (both write-after-write-data and write-before-write-data)
  assert_eq!(handle.call_service("s", "put", enc_put("alpha", "hello.txt", b"hello world!")).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "put_pre", enc_put("alpha", "pre.txt", b"pre-buffered")).await.unwrap(), vec![0]);

  // 3. has-object & object-info
  let hi = handle.call_service("s", "has_info", enc_pair("alpha", "hello.txt")).await.unwrap();
  assert_eq!(hi[0], 0);
  assert_eq!(hi[1], 1);
  assert_eq!(u64::from_le_bytes(hi[2..10].try_into().unwrap()), 12);
  let miss = handle.call_service("s", "has_info", enc_pair("alpha", "missing.txt")).await.unwrap();
  assert_eq!((miss[0], miss[1]), (0, 0));

  // 4. Range read (sync & async)
  let r_sync = handle.call_service("s", "get_sync", enc_range("alpha", "hello.txt", 6, 10)).await.unwrap();
  assert_eq!(r_sync[0], 0, "{label}: get_sync failed: {:?}", String::from_utf8_lossy(&r_sync[1..]));
  assert_eq!(u64::from_le_bytes(r_sync[1..9].try_into().unwrap()), 5);
  assert_eq!(&r_sync[9..], b"world");

  let r_async = handle.call_service("s", "get_async", enc_range("alpha", "hello.txt", 0, u64::MAX)).await.unwrap();
  assert_eq!(r_async[0], 0);
  assert_eq!(u64::from_le_bytes(r_async[1..9].try_into().unwrap()), 12);
  let expected_xor = b"hello world!".iter().fold(0u8, |acc, &b| acc ^ b);
  assert_eq!(r_async[9], expected_xor);

  // 5. list-objects with skip and pagination
  assert_eq!(handle.call_service("s", "put", enc_put("alpha", "a.bin", b"1")).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "put", enc_put("alpha", "z.bin", b"2")).await.unwrap(), vec![0]);
  let mut list_arg = Vec::new();
  list_arg.push(5);
  list_arg.extend_from_slice(b"alpha");
  list_arg.push(1); // skip 1 ("a.bin")
  list_arg.push(2); // page size 2
  let listed = handle.call_service("s", "list", list_arg).await.unwrap();
  assert_eq!(listed[0], 0, "{label}: list failed: {:?}", String::from_utf8_lossy(&listed[1..]));
  assert_eq!(listed[1], 1, "{label}: expected 1 skipped");
  assert!(listed[2] >= 2, "{label}: expected >= 2 pages, got {}", listed[2]);
  assert_eq!(listed[3], 3, "{label}: expected 3 remaining objects");
  let mut off = 4usize;
  let mut names = Vec::new();
  for _ in 0..listed[3] {
    let l = listed[off] as usize;
    off += 1;
    names.push(String::from_utf8(listed[off..off + l].to_vec()).unwrap());
    off += l;
  }
  assert_eq!(names, vec!["hello.txt", "pre.txt", "z.bin"]);

  // 6. copy-object & move-object across containers
  assert_eq!(handle.call_service("s", "copy", enc_quad("alpha", "hello.txt", "beta", "copied.txt")).await.unwrap(), vec![0]);
  let copied = handle.call_service("s", "get_sync", enc_range("beta", "copied.txt", 0, u64::MAX)).await.unwrap();
  assert_eq!(&copied[9..], b"hello world!");

  assert_eq!(handle.call_service("s", "move", enc_quad("alpha", "pre.txt", "beta", "moved.txt")).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("alpha", "pre.txt")).await.unwrap()[1], 0);
  let moved = handle.call_service("s", "get_sync", enc_range("beta", "moved.txt", 0, u64::MAX)).await.unwrap();
  assert_eq!(&moved[9..], b"pre-buffered");

  // 7. delete-object, delete-objects, clear, delete-container
  assert_eq!(handle.call_service("s", "del_obj", enc_pair("alpha", "a.bin")).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("alpha", "a.bin")).await.unwrap()[1], 0);

  let mut del_many = Vec::new();
  del_many.push(5);
  del_many.extend_from_slice(b"alpha");
  del_many.push(9);
  del_many.extend_from_slice(b"hello.txt");
  del_many.push(5);
  del_many.extend_from_slice(b"z.bin");
  assert_eq!(handle.call_service("s", "dels", del_many).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("alpha", "hello.txt")).await.unwrap()[1], 0);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("alpha", "z.bin")).await.unwrap()[1], 0);

  assert_eq!(handle.call_service("s", "clear", b"beta".to_vec()).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("beta", "copied.txt")).await.unwrap()[1], 0);
  assert_eq!(handle.call_service("s", "has_info", enc_pair("beta", "moved.txt")).await.unwrap()[1], 0);

  assert_eq!(handle.call_service("s", "delete_c", b"beta".to_vec()).await.unwrap(), vec![0]);
  assert_eq!(handle.call_service("s", "exists", b"beta".to_vec()).await.unwrap(), vec![0, 0]);
}

#[tokio::test]
async fn wasi_blobstore_end_to_end_memory_and_fs_backends() {
  run_end_to_end_blobstore_suite(BlobStore::new(), "memory").await;
  let dir = TempDir::new("cordis-blob-e2e");
  let fs_store = BlobStore::with_fs(dir.path()).expect("open fs blobstore");
  run_end_to_end_blobstore_suite(fs_store, "fs").await;
}

#[tokio::test]
async fn wasi_blobstore_allowlist_denial_and_ceiling_clamping() {
  // Deny-by-default capability set and ceiling clamping
  let manifest = WasmPluginManifest::new("blob-plugin").with_allowed_blob_containers(["public", "secret"]);
  assert!(manifest.has_policy_overrides());
  assert!(manifest.validate().is_ok());
  let caps = WasmCapabilitySet::from_manifest(&manifest).unwrap();
  assert!(caps.allowed_blob_containers().contains("public"));
  assert!(caps.allowed_blob_containers().contains("secret"));
  let ceiling = WasmCapabilityCeilingPolicy::allowlist(WasmCapabilitySet::deny_all().with_allowed_blob_containers(["public"]));
  let clamped = caps.clamp_to_policy(&ceiling, false);
  assert!(clamped.allowed_blob_containers().contains("public"));
  assert!(!clamped.allowed_blob_containers().contains("secret"));

  let caller = WasmRpcCallerContext::host().with_allowed_blob_containers(Arc::new(["public".to_owned()].into_iter().collect()));
  assert!(caller.check_blob_container("public").is_ok());
  assert!(caller.check_blob_container("secret").unwrap_err().contains("capability denied"));

  // Guest component cannot access unauthorized containers
  let store = BlobStore::new();
  store.create_container("public").unwrap();
  store.create_container("secret").unwrap();
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["public"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-acl", build_wasi_blobstore_component()).await.unwrap();
  let denied = handle.call_service("s", "exists", b"secret".to_vec()).await.unwrap();
  assert_eq!(denied[0], 1);
  assert!(String::from_utf8_lossy(&denied[1..]).contains("capability denied"));
  let denied_copy = handle.call_service("s", "copy", enc_quad("public", "a", "secret", "b")).await.unwrap();
  assert_eq!(denied_copy[0], 1);
  assert!(String::from_utf8_lossy(&denied_copy[1..]).contains("capability denied"));
}

#[tokio::test]
async fn wasi_blobstore_fs_symlink_traversal_and_abort_cleanup() {
  // Name validation rejects traversal, separators, NUL, and empty names with exact error reasons
  for (bad, expected_reason) in [
    ("", "cannot be empty"),
    (".", "path traversal segment is forbidden"),
    ("..", "path traversal segment is forbidden"),
    ("a..b", "path traversal segment is forbidden"),
    ("a/b", "contains forbidden path separator or NUL byte"),
    ("a\\b", "contains forbidden path separator or NUL byte"),
    ("a\0b", "contains forbidden path separator or NUL byte"),
  ] {
    let err = validate_blob_name("object", bad).unwrap_err();
    assert!(err.contains(expected_reason), "expected {bad:?} error to contain {expected_reason:?}, got: {err}");
  }

  let dir = TempDir::new("cordis-blob-sec");
  let store = BlobStore::with_fs(dir.path()).unwrap();
  store.create_container("box").unwrap();

  // Aborted write stream leaves no partial or temp files behind
  let loader = default_loader().with_blob_store(store.clone()).with_allowed_blob_containers(["box"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-abort", build_wasi_blobstore_component()).await.unwrap();
  assert_eq!(handle.call_service("s", "put_abort", enc_put("box", "partial.bin", b"should-not-commit")).await.unwrap(), vec![0]);
  assert!(!store.has_object("box", "partial.bin").unwrap());
  let entries: Vec<_> = std::fs::read_dir(dir.path().join("box")).unwrap().collect();
  assert!(entries.is_empty(), "aborted write left stray files: {entries:?}");

  // Symlink confinement rejection on Unix
  #[cfg(unix)]
  {
    let outside = TempDir::new("cordis-blob-outside");
    let secret_file = outside.path().join("secret.txt");
    std::fs::write(&secret_file, b"top-secret").unwrap();
    std::os::unix::fs::symlink(&secret_file, dir.path().join("box").join("escape.txt")).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("symbox")).unwrap();

    let err_obj = store.open_read("box", "escape.txt", 0, 100).err().unwrap();
    assert!(err_obj.contains("symlink"), "expected symlink error, got: {err_obj}");
    let err_cont = store.container_exists("symbox").unwrap_err();
    assert!(err_cont.contains("symlink"), "expected symlink container error, got: {err_cont}");
  }
}

#[tokio::test]
async fn wasi_blobstore_quotas_and_resource_limits_memory_and_fs() {
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(64).with_max_container_bytes(96).with_max_total_bytes(128).with_max_objects_per_container(2);
  let mem_backend = MemoryBlobBackend::with_quotas(quotas);
  let dir = TempDir::new("cordis-blob-quota");
  let fs_backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();

  for (label, store) in [("memory", BlobStore::with_backend(mem_backend)), ("fs", BlobStore::with_backend(fs_backend))] {
    store.create_container("q").unwrap();
    let loader = default_loader().with_blob_store(store.clone()).with_allowed_blob_containers(["q"]);
    let (_ctx, _fiber, handle) = load_blob_handle(&loader, &format!("blob-q-{label}"), build_wasi_blobstore_component()).await.unwrap();

    // Exceeds max_object_bytes (64)
    let too_big = handle.call_service("s", "put", enc_put("q", "big", &[b'x'; 80])).await.unwrap();
    assert_eq!(too_big[0], 1, "{label}: oversized object must fail");
    let too_big_err = String::from_utf8_lossy(&too_big[1..]);
    assert!(too_big_err.contains("max_object_bytes (64)"), "{label}: expected max_object_bytes error, got: {too_big_err}");
    assert!(!store.has_object("q", "big").unwrap());

    // Two 48-byte objects fit in 96-byte container quota
    assert_eq!(handle.call_service("s", "put", enc_put("q", "o1", &[b'a'; 48])).await.unwrap(), vec![0]);
    assert_eq!(handle.call_service("s", "put", enc_put("q", "o2", &[b'b'; 48])).await.unwrap(), vec![0]);

    // Third object exceeds max_objects_per_container (2)
    let third = handle.call_service("s", "put", enc_put("q", "o3", b"c")).await.unwrap();
    assert_eq!(third[0], 1, "{label}: 3rd object should exceed max_objects_per_container");
    let third_err = String::from_utf8_lossy(&third[1..]);
    assert!(third_err.contains("object quota (2) exceeded"), "{label}: expected object quota error, got: {third_err}");
  }

  // Resource table cap enforcement
  let limits = WasmResourceLimits { max_wasi_resources: 3, ..WasmResourceLimits::default() };
  let store = BlobStore::new();
  store.create_container("q").unwrap();
  let loader = permissive_loader(limits).with_blob_store(store).with_allowed_blob_containers(["q"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-res", build_wasi_blobstore_component()).await.unwrap();
  let mut leak_arg = vec![1, b'q', 10];
  let leak = handle.call_service("s", "leak", std::mem::take(&mut leak_arg)).await.unwrap();
  assert_eq!(leak[0], 3, "expected exactly 3 open containers before max_wasi_resources cap");
  assert_eq!(leak[1], 1, "expected error once resource table is full");
  let leak_err = String::from_utf8_lossy(&leak[2..]);
  assert!(leak_err.contains("WASI resource table limit exceeded"), "expected resource table limit error, got: {leak_err}");
}

#[tokio::test]
async fn wasi_blobstore_fs_streams_multi_megabyte_object_with_small_host_budget() {
  let dir = TempDir::new("cordis-blob-stream-mb");
  let store = BlobStore::with_fs(dir.path()).unwrap();
  store.create_container("media").unwrap();

  // Host heap budget is only 256 KiB and max_payload_bytes is 64 KiB, yet we stream a 2 MiB object!
  let limits = WasmResourceLimits { max_payload_bytes: 64 * 1024, max_wasi_http_host_bytes: 256 * 1024, max_host_calls: Some(2048), initial_fuel: Some(100_000_000), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_blob_store(store.clone()).with_allowed_blob_containers(["media"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-stream", build_wasi_blobstore_component()).await.unwrap();

  // 512 chunks * 4 KiB = 2 MiB
  let mut stream_cfg = 512u16.to_le_bytes().to_vec();
  stream_cfg.push(0x5A);
  let res = handle.call_service("s", "put_stream_mb", enc_put("media", "video.bin", &stream_cfg)).await.unwrap();
  assert_eq!(res, vec![0], "2 MiB streaming write should succeed under 256 KiB host heap budget");
  assert_eq!(store.object_info("media", "video.bin").unwrap().size, 2 * 1024 * 1024);

  // Sync consume must reject > max_payload_bytes (64 KiB)
  let sync_err = handle.call_service("s", "get_sync", enc_range("media", "video.bin", 0, u64::MAX)).await.unwrap();
  assert_eq!(sync_err[0], 1, "sync consume of 2 MiB object must fail under 64 KiB max_payload_bytes");
  let sync_msg = String::from_utf8_lossy(&sync_err[1..]);
  assert!(sync_msg.contains("exceeds maximum allowed (65536 bytes) for sync read"), "expected sync read limit error, got: {sync_msg}");

  // Async streaming read transfers all 2 MiB cleanly
  let async_ok = handle.call_service("s", "get_async", enc_range("media", "video.bin", 0, u64::MAX)).await.unwrap();
  assert_eq!(async_ok[0], 0);
  assert_eq!(u64::from_le_bytes(async_ok[1..9].try_into().unwrap()), 2 * 1024 * 1024);
  assert_eq!(async_ok[9], 0, "XOR of even count of 0x5A bytes is 0");
}

#[tokio::test]
async fn wasi_blobstore_supports_pluggable_custom_backend() {
  struct CountingBackend {
    inner: MemoryBlobBackend,
    creates: Arc<AtomicUsize>,
  }
  impl BlobBackend for CountingBackend {
    fn create_container(&self, name: &str) -> Result<(), String> {
      self.creates.fetch_add(1, Ordering::Relaxed);
      self.inner.create_container(name)
    }
    fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
      self.inner.get_container_info(name)
    }
    fn delete_container(&self, name: &str) -> Result<(), String> {
      self.inner.delete_container(name)
    }
    fn container_exists(&self, name: &str) -> Result<bool, String> {
      self.inner.container_exists(name)
    }
    fn list_objects(&self, container: &str) -> Result<Vec<String>, String> {
      self.inner.list_objects(container)
    }
    fn has_object(&self, container: &str, object: &str) -> Result<bool, String> {
      self.inner.has_object(container, object)
    }
    fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String> {
      self.inner.object_info(container, object)
    }
    fn open_read(&self, container: &str, object: &str, start: u64, end: u64) -> Result<Box<dyn BlobReadStream>, String> {
      self.inner.open_read(container, object, start, end)
    }
    fn begin_write(&self, container: &str, object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
      self.inner.begin_write(container, object)
    }
    fn delete_object(&self, container: &str, object: &str) -> Result<(), String> {
      self.inner.delete_object(container, object)
    }
    fn clear(&self, container: &str) -> Result<(), String> {
      self.inner.clear(container)
    }
  }

  let creates = Arc::new(AtomicUsize::new(0));
  let store = BlobStore::with_backend(CountingBackend { inner: MemoryBlobBackend::new(), creates: Arc::clone(&creates) });
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["custom"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-custom", build_wasi_blobstore_component()).await.unwrap();
  assert_eq!(handle.call_service("s", "create", b"custom".to_vec()).await.unwrap()[0], 0);
  assert_eq!(creates.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn wasi_blobstore_in_flight_quotas_and_drop_release_memory_and_fs() {
  // Exact local proof check: 4 concurrent uncommitted streams under 1024B container & total quota.
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(1024).with_max_container_bytes(1024).with_max_total_bytes(1024);
  let payload = vec![0u8; 1024];

  // 1. MemoryBlobBackend
  let mem_store = BlobStore::with_memory_quotas(quotas);
  mem_store.create_container("c").unwrap();
  let mut mem_streams = Vec::new();
  let mut mem_inflight_bytes = 0usize;
  for i in 0..4 {
    if let Ok(mut w) = mem_store.begin_write("c", &format!("obj-{i}"))
      && w.write_chunk(&payload).is_ok()
    {
      mem_inflight_bytes += 1024;
      mem_streams.push(w);
    }
  }
  assert_eq!(mem_inflight_bytes, 1024, "memory in-flight bytes must stay <= 1024");
  drop(mem_streams);
  // After dropping aborted streams, quota is immediately freed for subsequent writes.
  let mut w = mem_store.begin_write("c", "after-drop").unwrap();
  w.write_chunk(&payload).unwrap();
  w.finish().unwrap();
  assert_eq!(mem_store.object_info("c", "after-drop").unwrap().size, 1024);

  // 2. FsBlobBackend
  let dir = TempDir::new("cordis-blob-inflight-fs");
  let fs_store = BlobStore::with_fs_quotas(dir.path(), quotas).unwrap();
  fs_store.create_container("c").unwrap();
  let mut fs_streams = Vec::new();
  let mut fs_inflight_bytes = 0usize;
  for i in 0..4 {
    if let Ok(mut w) = fs_store.begin_write("c", &format!("obj-{i}"))
      && w.write_chunk(&payload).is_ok()
    {
      fs_inflight_bytes += 1024;
      fs_streams.push(w);
    }
  }
  assert_eq!(fs_inflight_bytes, 1024, "fs in-flight bytes must stay <= 1024");
  let disk_tmp_bytes: u64 = std::fs::read_dir(dir.path().join("c")).unwrap().filter_map(Result::ok).map(|e| e.metadata().unwrap().len()).sum();
  assert!(disk_tmp_bytes <= 1024, "fs temp files on disk ({disk_tmp_bytes}B) must stay <= 1024B");
  drop(fs_streams);
  let mut w = fs_store.begin_write("c", "after-drop").unwrap();
  w.write_chunk(&payload).unwrap();
  w.finish().unwrap();
  assert_eq!(fs_store.object_info("c", "after-drop").unwrap().size, 1024);

  // 3. Concurrent active write stream cap enforcement & immediate release on drop
  let stream_quotas = BlobQuotaConfig::default().with_max_in_flight_streams(2);
  let dir2 = TempDir::new("cordis-blob-stream-cap");
  for (label, store) in [("memory", BlobStore::with_memory_quotas(stream_quotas)), ("fs", BlobStore::with_fs_quotas(dir2.path(), stream_quotas).unwrap())] {
    store.create_container("s").unwrap();
    let w1 = store.begin_write("s", "a").unwrap();
    let w2 = store.begin_write("s", "b").unwrap();
    let err = store.begin_write("s", "c").err().expect("3rd concurrent stream must fail");
    assert!(err.contains("in-flight write stream limit"), "{label}: unexpected error: {err}");
    drop(w1);
    let mut w3 = store.begin_write("s", "c").unwrap();
    w3.write_chunk(b"ok").unwrap();
    w3.finish().unwrap();
    drop(w2);
  }
}

fn wat_blobstore_write_preamble(mem: &str, include_finish: bool) -> String {
  let fin_export = if include_finish { "\n        (export \"[static]outgoing-value.finish\" (func (param \"this\" (own $ov)) (result (result (error string)))))" } else { "" };
  let fin_alias = if include_finish { "\n      (alias export $bs-types \"[static]outgoing-value.finish\" (func $f-ov-fin))" } else { "" };
  let fin_lower = if include_finish { "\n      (core func $c-ov-fin (canon lower (func $f-ov-fin) (memory $memory) (realloc $realloc)))" } else { "" };
  format!(
    r#"      (import "wasi:io/error@0.2.0" (instance $io-err (export "error" (type $err (sub resource)))))
      (alias export $io-err "error" (type $io-err-ty))
      (import "wasi:io/streams@0.2.0" (instance $io-streams
        (alias outer 1 $io-err-ty (type $e-outer))
        (export "error" (type $e (eq $e-outer)))
        (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
        (export "stream-error" (type $se (eq $se-def)))
        (export "output-stream" (type $out (sub resource)))
        (export "[method]output-stream.blocking-write-and-flush" (func (param "self" (borrow $out)) (param "contents" (list u8)) (result (result (error $se)))))
      ))
      (alias export $io-streams "output-stream" (type $out-ty))
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (alias outer 1 $out-ty (type $out-outer))
        (export "output-stream" (type $out-s (eq $out-outer)))
        (export "outgoing-value" (type $ov (sub resource)))
        (export "[static]outgoing-value.new-outgoing-value" (func (result (own $ov))))
        (export "[method]outgoing-value.outgoing-value-write-body" (func (param "self" (borrow $ov)) (result (result (own $out-s))))){fin_export}
      ))
      (alias export $bs-types "outgoing-value" (type $ov-ty))
      (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
        (alias outer 1 $ov-ty (type $ov-o))
        (export "outgoing-value" (type $ov (eq $ov-o)))
        (export "container" (type $c (sub resource)))
        (export "[method]container.write-data" (func (param "self" (borrow $c)) (param "name" string) (param "data" (borrow $ov)) (result (result (error string)))))
      ))
      (alias export $bs-cont "container" (type $c-ty))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (alias outer 1 $c-ty (type $c-o))
        (export "container" (type $c (eq $c-o)))
        (export "get-container" (func (param "name" string) (result (result (own $c) (error string)))))
      ))
      (alias export $io-streams "[method]output-stream.blocking-write-and-flush" (func $f-out-write))
      (alias export $bs-types "[static]outgoing-value.new-outgoing-value" (func $f-ov-new))
      (alias export $bs-types "[method]outgoing-value.outgoing-value-write-body" (func $f-ov-body)){fin_alias}
      (alias export $bs-cont "[method]container.write-data" (func $f-c-write))
      (alias export $bs "get-container" (func $f-get))
      {mem}
      (core func $c-out-write (canon lower (func $f-out-write) (memory $memory) (realloc $realloc)))
      (core func $c-out-drop (canon resource.drop $out-ty))
      (core func $c-io-edrop (canon resource.drop $io-err-ty))
      (core func $c-ov-new (canon lower (func $f-ov-new)))
      (core func $c-ov-body (canon lower (func $f-ov-body) (memory $memory))){fin_lower}
      (core func $c-ov-drop (canon resource.drop $ov-ty))
      (core func $c-c-write (canon lower (func $f-c-write) (memory $memory) (realloc $realloc)))
      (core func $c-c-drop (canon resource.drop $c-ty))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))"#
  )
}

macro_rules! impl_stub_blob_backend_defaults {
  (size: $size:expr) => {
    fn create_container(&self, _: &str) -> Result<(), String> {
      Ok(())
    }
    fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
      Ok(BlobContainerMetadata { name: name.to_owned(), created_at: 0 })
    }
    fn delete_container(&self, _: &str) -> Result<(), String> {
      Ok(())
    }
    fn container_exists(&self, _: &str) -> Result<bool, String> {
      Ok(true)
    }
    fn list_objects(&self, _: &str) -> Result<Vec<String>, String> {
      Ok(Vec::new())
    }
    fn has_object(&self, _: &str, _: &str) -> Result<bool, String> {
      Ok(true)
    }
    fn object_info(&self, container: &str, object: &str) -> Result<BlobObjectMetadata, String> {
      Ok(BlobObjectMetadata { name: object.to_owned(), container: container.to_owned(), created_at: 0, size: $size })
    }
    fn delete_object(&self, _: &str, _: &str) -> Result<(), String> {
      Ok(())
    }
    fn clear(&self, _: &str) -> Result<(), String> {
      Ok(())
    }
  };
}

#[tokio::test]
async fn wasi_blobstore_streaming_host_heap_budget_and_dropped_outgoing_value() {
  // Guest binds outgoing-value via write-data, takes output-stream, DROPS outgoing-value,
  // then streams 4 KiB chunks into MemoryBlobBackend until HostHeapBudget rejects it.
  let mem = mem_mod_wat(8, 131072, "");
  let preamble = wat_blobstore_write_preamble(&mem, false);
  let wat = format!(
    r#"(component
{preamble}
      (core module $impl
        (import "env" "memory" (memory 8))
        (import "env" "out-write" (func $out-write (param i32 i32 i32 i32)))
        (import "env" "out-drop" (func $out-drop (param i32)))
        (import "env" "io-edrop" (func $io-edrop (param i32)))
        (import "env" "ov-new" (func $ov-new (result i32)))
        (import "env" "ov-body" (func $ov-body (param i32 i32)))
        (import "env" "ov-drop" (func $ov-drop (param i32)))
        (import "env" "c-write" (func $c-write (param i32 i32 i32 i32 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (data (i32.const 1024) "box")
        (data (i32.const 1040) "obj")
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $c i32) (local $ov i32) (local $os i32) (local $i i32) (local $failed i32)
          (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $c (i32.load (i32.const 516)))
          (local.set $ov (call $ov-new))
          (call $c-write (local.get $c) (i32.const 1040) (i32.const 3) (local.get $ov) (i32.const 512))
          (call $ov-body (local.get $ov) (i32.const 512))
          (local.set $os (i32.load (i32.const 516)))
          ;; Drop outgoing-value and container while keeping output-stream open!
          (call $ov-drop (local.get $ov))
          (call $c-drop (local.get $c))
          (local.set $i (i32.const 0))
          (local.set $failed (i32.const 0))
          (block $done (loop $lp
            (br_if $done (i32.ge_u (local.get $i) (i32.const 8)))
            (call $out-write (local.get $os) (i32.const 65536) (i32.const 4096) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
              (local.set $failed (i32.const 1))
              (br $done)
            ))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $lp)
          ))
          (call $out-drop (local.get $os))
          (i32.store8 (i32.const 2048) (local.get $i))
          (i32.store8 (i32.const 2049) (local.get $failed))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 2))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "out-write" (func $c-out-write)) (export "out-drop" (func $c-out-drop)) (export "io-edrop" (func $c-io-edrop))
        (export "ov-new" (func $c-ov-new)) (export "ov-body" (func $c-ov-body)) (export "ov-drop" (func $c-ov-drop))
        (export "c-write" (func $c-c-write)) (export "c-drop" (func $c-c-drop)) (export "get" (func $c-get))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse dropped-ov component");
  let store = BlobStore::new();
  store.create_container("box").unwrap();
  // Host heap budget is 10 KiB: at most 2 chunks of 4 KiB can succeed before HostHeapBudget rejects.
  let limits = WasmResourceLimits { max_wasi_http_host_bytes: 10 * 1024, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_blob_store(store).with_allowed_blob_containers(["box"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-heap-cap", wasm).await.unwrap();
  let out = handle.call_service("s", "go", Vec::new()).await.unwrap();
  assert_eq!(out[1], 1, "streaming write into MemoryBlobBackend must fail when HostHeapBudget is exceeded");
  assert!(out[0] <= 2, "expected <= 2 chunks (8 KiB) under 10 KiB HostHeapBudget, got {}", out[0]);
}

#[tokio::test]
async fn wasi_blobstore_raii_stream_tracking_and_body_taken_rollback() {
  // Component that tests:
  // 1) body_taken rollback when wasi_table.push fails (tight max_wasi_resources)
  // 2) leaked BlobInputStream and BlobOutputStream force WasiHttpProxy recycling & clean up temp files
  let mem = mem_mod_wat(4, 32768, "");
  let rollback_wat = format!(
    r#"(component
      (import "wasi:io/streams@0.2.0" (instance $io-streams
        (export "output-stream" (type $out (sub resource)))
      ))
      (alias export $io-streams "output-stream" (type $out-ty))
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (alias outer 1 $out-ty (type $out-outer))
        (export "output-stream" (type $out-s (eq $out-outer)))
        (export "outgoing-value" (type $ov (sub resource)))
        (export "[static]outgoing-value.new-outgoing-value" (func (result (own $ov))))
        (export "[method]outgoing-value.outgoing-value-write-body" (func (param "self" (borrow $ov)) (result (result (own $out-s)))))
      ))
      (alias export $bs-types "outgoing-value" (type $ov-ty))
      (alias export $bs-types "[static]outgoing-value.new-outgoing-value" (func $f-ov-new))
      (alias export $bs-types "[method]outgoing-value.outgoing-value-write-body" (func $f-ov-body))
      {mem}
      (core func $c-out-drop (canon resource.drop $out-ty))
      (core func $c-ov-new (canon lower (func $f-ov-new)))
      (core func $c-ov-body (canon lower (func $f-ov-body) (memory $memory)))
      (core func $c-ov-drop (canon resource.drop $ov-ty))
      (core module $impl
        (import "env" "memory" (memory 4))
        (import "env" "out-drop" (func $out-drop (param i32)))
        (import "env" "ov-new" (func $ov-new (result i32)))
        (import "env" "ov-body" (func $ov-body (param i32 i32)))
        (import "env" "ov-drop" (func $ov-drop (param i32)))
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
          (local $ov1 i32) (local $ov2 i32) (local $first_err i32) (local $second_ok i32)
          ;; With max_wasi_resources = 2, ov1 and ov2 fill the table.
          (local.set $ov1 (call $ov-new))
          (local.set $ov2 (call $ov-new))
          ;; Push BlobOutputStream fails because resource table is full -> must roll back body_taken!
          (call $ov-body (local.get $ov1) (i32.const 512))
          (local.set $first_err (i32.load8_u (i32.const 512)))
          ;; Drop ov2 to free a table slot, then retry write-body on ov1 -> must succeed!
          (call $ov-drop (local.get $ov2))
          (call $ov-body (local.get $ov1) (i32.const 512))
          (local.set $second_ok (i32.eqz (i32.load8_u (i32.const 512))))
          (if (local.get $second_ok) (then (call $out-drop (i32.load (i32.const 516)))))
          (call $ov-drop (local.get $ov1))
          (i32.store8 (i32.const 2048) (local.get $first_err))
          (i32.store8 (i32.const 2049) (local.get $second_ok))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 2))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "out-drop" (func $c-out-drop))
        (export "ov-new" (func $c-ov-new)) (export "ov-body" (func $c-ov-body)) (export "ov-drop" (func $c-ov-drop))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let rollback_wasm = wat::parse_str(&rollback_wat).expect("parse rollback component");
  let limits = WasmResourceLimits { max_wasi_resources: 2, ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_blob_store(BlobStore::new());
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-rollback", rollback_wasm).await.unwrap();
  let res = handle.call_service("s", "test", Vec::new()).await.unwrap();
  assert_eq!(res, vec![1, 1], "first write-body must fail on full table and roll back body_taken so retry succeeds");

  // WasiHttpProxy recycling check: leaked BlobInputStream or BlobOutputStream triggers check-in recycle,
  // removes uncommitted .cordis-blob-tmp-* files, while clean drop reuses the instance.
  #[cfg(feature = "wasi-http")]
  {
    use cordis_package_wasm::WasiHttpIncomingRequestData;
    let dir = TempDir::new("cordis-blob-http-recycle");
    let store = BlobStore::with_fs(dir.path()).unwrap();
    store.create_container("box").unwrap();
    {
      let mut w = store.begin_write("box", "seed.txt").unwrap();
      w.write_chunk(b"seed-data").unwrap();
      w.finish().unwrap();
    }
    let types_decl = crate::common::WASI_HTTP_TYPES_IMPORT_DECL.replace(
      r#"(export "[method]incoming-request.consume" (func (param "self" (borrow $inc-req)) (result (result (own $inc-body)))))"#,
      r#"(export "[method]incoming-request.consume" (func (param "self" (borrow $inc-req)) (result (result (own $inc-body)))))
        (export "[method]incoming-request.path-with-query" (func (param "self" (borrow $inc-req)) (result (option string))))"#,
    );
    let http_wat = format!(
      r#"(component
      {types_decl}
      (alias export $io-streams "input-stream" (type $in-ty))
      (alias export $io-streams "output-stream" (type $out-ty))
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (alias outer 1 $in-ty (type $in-outer))
        (export "input-stream" (type $in-s (eq $in-outer)))
        (alias outer 1 $out-ty (type $out-outer))
        (export "output-stream" (type $out-s (eq $out-outer)))
        (export "outgoing-value" (type $ov (sub resource)))
        (export "incoming-value" (type $iv (sub resource)))
        (export "[static]outgoing-value.new-outgoing-value" (func (result (own $ov))))
        (export "[method]outgoing-value.outgoing-value-write-body" (func (param "self" (borrow $ov)) (result (result (own $out-s)))))
        (export "[static]incoming-value.incoming-value-consume-async" (func (param "this" (own $iv)) (result (result (own $in-s) (error string)))))
      ))
      (alias export $bs-types "outgoing-value" (type $ov-ty))
      (alias export $bs-types "incoming-value" (type $iv-ty))
      (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
        (alias outer 1 $ov-ty (type $ov-o))
        (export "outgoing-value" (type $ov (eq $ov-o)))
        (alias outer 1 $iv-ty (type $iv-o))
        (export "incoming-value" (type $iv (eq $iv-o)))
        (export "container" (type $c (sub resource)))
        (export "[method]container.get-data" (func (param "self" (borrow $c)) (param "name" string) (param "start" u64) (param "end" u64) (result (result (own $iv) (error string)))))
        (export "[method]container.write-data" (func (param "self" (borrow $c)) (param "name" string) (param "data" (borrow $ov)) (result (result (error string)))))
      ))
      (alias export $bs-cont "container" (type $c-ty))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (alias outer 1 $c-ty (type $c-o))
        (export "container" (type $c (eq $c-o)))
        (export "get-container" (func (param "name" string) (result (result (own $c) (error string)))))
      ))
      (alias export $http-types "incoming-request" (type $in-req-ty))
      (alias export $http-types "response-outparam" (type $outparam-ty))
      (alias export $http-types "[constructor]fields" (func $f-fields-new))
      (alias export $http-types "[method]incoming-request.path-with-query" (func $f-req-path))
      (alias export $http-types "[constructor]outgoing-response" (func $f-resp-new))
      (alias export $http-types "[method]outgoing-response.set-status-code" (func $f-resp-status))
      (alias export $http-types "[static]response-outparam.set" (func $f-outparam-set))
      (alias export $bs-types "[static]outgoing-value.new-outgoing-value" (func $f-ov-new))
      (alias export $bs-types "[method]outgoing-value.outgoing-value-write-body" (func $f-ov-body))
      (alias export $bs-types "[static]incoming-value.incoming-value-consume-async" (func $f-iv-async))
      (alias export $bs-cont "[method]container.get-data" (func $f-c-get))
      (alias export $bs-cont "[method]container.write-data" (func $f-c-write))
      (alias export $bs "get-container" (func $f-get))
      (core module $mem_mod
        (memory (export "memory") 4)
        (global $bump (mut i32) (i32.const 8192))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32)
          (local.set $p (global.get $bump))
          (global.set $bump (i32.add (local.get $p) (local.get 3)))
          (local.get $p)
        )
      )
      (core instance $mem_inst (instantiate $mem_mod))
      (alias core export $mem_inst "memory" (core memory $memory))
      (alias core export $mem_inst "realloc" (core func $realloc))
      (core func $c-in-drop (canon resource.drop $in-ty))
      (core func $c-out-drop (canon resource.drop $out-ty))
      (core func $c-ov-new (canon lower (func $f-ov-new)))
      (core func $c-ov-body (canon lower (func $f-ov-body) (memory $memory)))
      (core func $c-ov-drop (canon resource.drop $ov-ty))
      (core func $c-iv-async (canon lower (func $f-iv-async) (memory $memory) (realloc $realloc)))
      (core func $c-c-get (canon lower (func $f-c-get) (memory $memory) (realloc $realloc)))
      (core func $c-c-write (canon lower (func $f-c-write) (memory $memory) (realloc $realloc)))
      (core func $c-c-drop (canon resource.drop $c-ty))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
      (core func $c-fields-new (canon lower (func $f-fields-new)))
      (core func $c-req-path (canon lower (func $f-req-path) (memory $memory) (realloc $realloc)))
      (core func $c-resp-new (canon lower (func $f-resp-new)))
      (core func $c-resp-status (canon lower (func $f-resp-status)))
      (core func $c-outparam-set (canon lower (func $f-outparam-set) (memory $memory)))
      (core module $impl
        (import "env" "memory" (memory 4))
        (import "env" "in-drop" (func $in-drop (param i32)))
        (import "env" "out-drop" (func $out-drop (param i32)))
        (import "env" "ov-new" (func $ov-new (result i32)))
        (import "env" "ov-body" (func $ov-body (param i32 i32)))
        (import "env" "ov-drop" (func $ov-drop (param i32)))
        (import "env" "iv-async" (func $iv-async (param i32 i32)))
        (import "env" "c-get" (func $c-get (param i32 i32 i32 i64 i64 i32)))
        (import "env" "c-write" (func $c-write (param i32 i32 i32 i32 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (import "env" "fields-new" (func $fields-new (result i32)))
        (import "env" "req-path" (func $req-path (param i32 i32)))
        (import "env" "resp-new" (func $resp-new (param i32) (result i32)))
        (import "env" "resp-status" (func $resp-status (param i32 i32) (result i32)))
        (import "env" "outparam-set" (func $outparam-set (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
        (global $calls (mut i32) (i32.const 0))
        (data (i32.const 1024) "box")
        (data (i32.const 1040) "seed.txt")
        (data (i32.const 1056) "leaked.tmp")
        (func (export "handle") (param $req i32) (param $out i32)
          (local $c i32) (local $iv i32) (local $is i32) (local $ov i32) (local $os i32)
          (local $p i32) (local $mode i32) (local $resp i32)
          (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
          (call $req-path (local.get $req) (i32.const 512))
          (local.set $p (i32.load (i32.const 516)))
          ;; mode = 2nd byte of path: 'c' (/clean), 'r' (/read-leak), 'w' (/write-leak)
          (local.set $mode (i32.load8_u (i32.add (local.get $p) (i32.const 1))))
          (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $c (i32.load (i32.const 516)))
          (if (i32.eq (local.get $mode) (i32.const 119)) (then
            ;; /write-leak: bind write-data, open output-stream, drop container & ov, LEAK output-stream!
            (local.set $ov (call $ov-new))
            (call $c-write (local.get $c) (i32.const 1056) (i32.const 10) (local.get $ov) (i32.const 512))
            (call $ov-body (local.get $ov) (i32.const 512))
            (local.set $os (i32.load (i32.const 516)))
            (call $ov-drop (local.get $ov))
            (call $c-drop (local.get $c))
          ) (else
            (call $c-get (local.get $c) (i32.const 1040) (i32.const 8) (i64.const 0) (i64.const 8) (i32.const 512))
            (local.set $iv (i32.load (i32.const 516)))
            (call $iv-async (local.get $iv) (i32.const 512))
            (local.set $is (i32.load (i32.const 516)))
            (call $c-drop (local.get $c))
            (if (i32.eq (local.get $mode) (i32.const 99)) (then
              ;; /clean: drop input-stream cleanly so instance is reused
              (call $in-drop (local.get $is))
            ))
          ))
          (local.set $resp (call $resp-new (call $fields-new)))
          ;; Encode instance call count as HTTP status 200 + calls (201 = fresh instance, 202 = reused)
          (drop (call $resp-status (local.get $resp) (i32.add (i32.const 200) (global.get $calls))))
          (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "in-drop" (func $c-in-drop)) (export "out-drop" (func $c-out-drop))
        (export "ov-new" (func $c-ov-new)) (export "ov-body" (func $c-ov-body)) (export "ov-drop" (func $c-ov-drop))
        (export "iv-async" (func $c-iv-async)) (export "c-get" (func $c-c-get)) (export "c-write" (func $c-c-write))
        (export "c-drop" (func $c-c-drop)) (export "get" (func $c-get))
        (export "fields-new" (func $c-fields-new)) (export "req-path" (func $c-req-path))
        (export "resp-new" (func $c-resp-new)) (export "resp-status" (func $c-resp-status))
        (export "outparam-set" (func $c-outparam-set))
      ))))
      (alias core export $impl_inst "handle" (core func $c-handle))
      (func $l-handle (param "request" (own $in-req-ty)) (param "response-out" (own $outparam-ty))
        (canon lift (core func $c-handle))
      )
      (instance $ih
        (export "incoming-request" (type $in-req-ty))
        (export "response-outparam" (type $outparam-ty))
        (export "handle" (func $l-handle))
      )
      (export "wasi:http/incoming-handler@0.2.0" (instance $ih))
    )"#
    );
    let http_wasm = wat::parse_str(&http_wat).expect("parse http blob recycle component");
    let limits = WasmResourceLimits { max_concurrent_instances: Some(1), max_invocations_per_instance: Some(100), ..WasmResourceLimits::default() };
    let loader = permissive_loader(limits).with_blob_store(store.clone()).with_allowed_blob_containers(["box"]);
    let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-http-recycle", http_wasm).await.unwrap();
    let req = |path: &str| WasiHttpIncomingRequestData {
      method: "GET".to_owned(),
      scheme: Some("http".to_owned()),
      authority: Some("localhost".to_owned()),
      path_with_query: Some(path.to_owned()),
      headers: Vec::new(),
      body: Vec::new(),
    };
    // 1. Clean drop reuses instance: 201 -> 202
    assert_eq!(handle.handle_wasi_http_request(req("/clean")).await.unwrap().status, 201);
    assert_eq!(handle.handle_wasi_http_request(req("/clean")).await.unwrap().status, 202);
    // 2. Leaking BlobInputStream forces check-in recycle: next request sees fresh instance (201)
    assert_eq!(handle.handle_wasi_http_request(req("/read-leak")).await.unwrap().status, 203);
    assert_eq!(handle.handle_wasi_http_request(req("/clean")).await.unwrap().status, 201, "leaked BlobInputStream must recycle WasiHttpProxy instance");
    // 3. Leaking BlobOutputStream forces check-in recycle & deletes .cordis-blob-tmp-* file
    assert_eq!(handle.handle_wasi_http_request(req("/write-leak")).await.unwrap().status, 202);
    assert_eq!(handle.handle_wasi_http_request(req("/clean")).await.unwrap().status, 201, "leaked BlobOutputStream must recycle WasiHttpProxy instance");
    // Ensure no stray .cordis-blob-tmp-* file remains after recycling!
    let mut tmp_files = Vec::new();
    for _ in 0..1024 {
      tmp_files = std::fs::read_dir(dir.path().join("box")).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_str().is_some_and(|s| s.starts_with(".cordis-blob-tmp-"))).collect();
      if tmp_files.is_empty() {
        break;
      }
      tokio::task::yield_now().await;
      std::thread::yield_now();
    }
    assert!(tmp_files.is_empty(), "recycled leaked BlobOutputStream left stray temp files: {tmp_files:?}");
  }
}

#[tokio::test]
async fn wasi_blobstore_async_pollable_offload_zero_read_and_finish_wait() {
  use std::sync::mpsc;

  // 1. Zero-byte read contract on MemoryBlobBackend and FsBlobBackend: must return empty Vec without advancing!
  let dir = TempDir::new("cordis-blob-zero-read");
  for (label, store) in [("memory", BlobStore::new()), ("fs", BlobStore::with_fs(dir.path()).unwrap())] {
    store.create_container("z").unwrap();
    let mut w = store.begin_write("z", "data").unwrap();
    w.write_chunk(b"abcdef").unwrap();
    w.finish().unwrap();
    let mut r = store.open_read("z", "data", 0, 5).unwrap();
    assert_eq!(r.read_chunk(0).unwrap(), Some(Vec::new()), "{label}: read_chunk(0) must return empty chunk");
    assert_eq!(r.read_chunk(6).unwrap(), Some(b"abcdef".to_vec()), "{label}: read_chunk(0) must not advance stream");
    assert_eq!(r.read_chunk(0).unwrap(), None, "{label}: EOF after draining");
  }

  // 2. Custom blocking BlobBackend gated by channels (zero sleep!):
  // If read_chunk or write_chunk ran synchronously on the current-thread Tokio runtime, it would deadlock;
  // because BlobInputStream & BlobOutputStream offload via spawn_blocking, a concurrent Tokio task unblocks them!
  struct GatedReadStream {
    data: Vec<u8>,
    off: usize,
    entered: mpsc::Sender<()>,
    release: Arc<std::sync::Mutex<mpsc::Receiver<()>>>,
  }
  impl BlobReadStream for GatedReadStream {
    fn size(&self) -> u64 {
      self.data.len() as u64
    }
    fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
      if self.off >= self.data.len() {
        return Ok(None);
      }
      if max_bytes == 0 {
        return Ok(Some(Vec::new()));
      }
      let _ = self.entered.send(());
      let _ = self.release.lock().unwrap().recv();
      let take = (self.data.len() - self.off).min(max_bytes);
      let chunk = self.data[self.off..self.off + take].to_vec();
      self.off += take;
      Ok(Some(chunk))
    }
  }
  struct GatedWriteStream {
    buf: Vec<u8>,
    committed: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    entered: mpsc::Sender<()>,
    release: Arc<std::sync::Mutex<mpsc::Receiver<()>>>,
  }
  impl BlobWriteStream for GatedWriteStream {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
      let _ = self.entered.send(());
      let _ = self.release.lock().unwrap().recv();
      self.buf.extend_from_slice(chunk);
      Ok(())
    }
    fn finish(self: Box<Self>) -> Result<(), String> {
      *self.committed.lock().unwrap() = Some(self.buf);
      Ok(())
    }
  }
  struct GatedBackend {
    read_entered: mpsc::Sender<()>,
    read_release: Arc<std::sync::Mutex<mpsc::Receiver<()>>>,
    write_entered: mpsc::Sender<()>,
    write_release: Arc<std::sync::Mutex<mpsc::Receiver<()>>>,
    committed: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
  }
  impl BlobBackend for GatedBackend {
    impl_stub_blob_backend_defaults!(size: 6);
    fn open_read(&self, _: &str, _: &str, _: u64, _: u64) -> Result<Box<dyn BlobReadStream>, String> {
      Ok(Box::new(GatedReadStream { data: b"offload".to_vec(), off: 0, entered: self.read_entered.clone(), release: Arc::clone(&self.read_release) }))
    }
    fn begin_write(&self, _: &str, _: &str) -> Result<Box<dyn BlobWriteStream>, String> {
      Ok(Box::new(GatedWriteStream { buf: Vec::new(), committed: Arc::clone(&self.committed), entered: self.write_entered.clone(), release: Arc::clone(&self.write_release) }))
    }
  }

  let (r_ent_tx, r_ent_rx) = mpsc::channel();
  let (r_rel_tx, r_rel_rx) = mpsc::channel();
  let (w_ent_tx, w_ent_rx) = mpsc::channel();
  let (w_rel_tx, w_rel_rx) = mpsc::channel();
  let committed = Arc::new(std::sync::Mutex::new(None));
  let store = BlobStore::with_backend(GatedBackend {
    read_entered: r_ent_tx,
    read_release: Arc::new(std::sync::Mutex::new(r_rel_rx)),
    write_entered: w_ent_tx,
    write_release: Arc::new(std::sync::Mutex::new(w_rel_rx)),
    committed: Arc::clone(&committed),
  });
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["g"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-gated", build_wasi_blobstore_component()).await.unwrap();

  // Streaming write runs on blocking pool while concurrent Tokio task unblocks it and finish() awaits completion
  let write_task = tokio::spawn({
    let h = handle.clone();
    async move { h.call_service("s", "put", enc_put("g", "f", b"async-write")).await.unwrap() }
  });
  tokio::task::spawn_blocking(move || w_ent_rx.recv().unwrap()).await.unwrap();
  w_rel_tx.send(()).unwrap();
  assert_eq!(write_task.await.unwrap(), vec![0]);
  assert_eq!(committed.lock().unwrap().as_deref(), Some(b"async-write".as_slice()));

  // Streaming read runs on blocking pool while concurrent Tokio task unblocks it
  let read_task = tokio::spawn({
    let h = handle.clone();
    async move { h.call_service("s", "get_async", enc_range("g", "f", 0, 100)).await.unwrap() }
  });
  tokio::task::spawn_blocking(move || r_ent_rx.recv().unwrap()).await.unwrap();
  r_rel_tx.send(()).unwrap();
  let read_out = read_task.await.unwrap();
  assert_eq!(read_out[0], 0);
  assert_eq!(u64::from_le_bytes(read_out[1..9].try_into().unwrap()), 7);
}

#[tokio::test]
async fn wasi_blobstore_fs_concurrent_clear_delete_and_move_object_edge_cases() {
  use cordis_package_wasm::BlobObjectId;

  let dir = TempDir::new("cordis-blob-move-edge");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(1024).with_max_container_bytes(1024).with_max_total_bytes(1024).with_max_objects_per_container(2).with_max_total_objects(2);
  let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  backend.create_container("a").unwrap();
  backend.create_container("b").unwrap();

  let put = |c: &str, o: &str, data: &[u8]| {
    let mut w = backend.begin_write(c, o).unwrap();
    w.write_chunk(data).unwrap();
    w.finish().unwrap();
  };
  put("a", "x", &[1u8; 512]);
  put("a", "y", &[2u8; 512]);
  assert_eq!((backend.total_bytes(), backend.total_objects()), (1024, 2));

  // 1. Self-move succeeds and preserves quotas
  backend.move_object(&BlobObjectId { container: "a".into(), object: "x".into() }, &BlobObjectId { container: "a".into(), object: "x".into() }).unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (1024, 2));

  // 2. Cross-container move succeeds EVEN WHEN total_objects == max_total_objects and total_bytes == max_total_bytes!
  backend.move_object(&BlobObjectId { container: "a".into(), object: "x".into() }, &BlobObjectId { container: "b".into(), object: "x_moved".into() }).unwrap();
  assert!(!backend.has_object("a", "x").unwrap());
  assert_eq!(backend.object_info("b", "x_moved").unwrap().size, 512);
  assert_eq!((backend.total_bytes(), backend.total_objects()), (1024, 2));

  // 3. Same-container overwrite reduces total_bytes & total_objects accurately
  assert!(backend.begin_write("b", "z").is_err(), "3rd object must exceed max_total_objects");
  backend.move_object(&BlobObjectId { container: "a".into(), object: "y".into() }, &BlobObjectId { container: "b".into(), object: "y_moved".into() }).unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (1024, 2));
  backend.move_object(&BlobObjectId { container: "b".into(), object: "y_moved".into() }, &BlobObjectId { container: "b".into(), object: "x_moved".into() }).unwrap();
  assert!(!backend.has_object("b", "y_moved").unwrap());
  assert_eq!(backend.object_info("b", "x_moved").unwrap().size, 512);
  assert_eq!((backend.total_bytes(), backend.total_objects()), (512, 1));

  // 4. Destination container byte quota enforcement on cross-container move
  put("a", "big", &[4u8; 512]);
  // Now a has 512B, b has 512B. Total = 1024B. Moving big -> b (new) fits (512+512=1024).
  backend.move_object(&BlobObjectId { container: "a".into(), object: "big".into() }, &BlobObjectId { container: "b".into(), object: "big2".into() }).unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (1024, 2));
  // Verify destination container byte quota rejection when moving into an already-full container.
  let dir_tight = TempDir::new("cordis-blob-move-tight");
  let tight_quotas = BlobQuotaConfig::default().with_max_object_bytes(512).with_max_container_bytes(512).with_max_total_bytes(1024).with_max_objects_per_container(4).with_max_total_objects(4);
  let tight = FsBlobBackend::open_with_quotas(dir_tight.path(), tight_quotas).unwrap();
  tight.create_container("src").unwrap();
  tight.create_container("dst").unwrap();
  let mut w1 = tight.begin_write("src", "s1").unwrap();
  w1.write_chunk(&[1u8; 400]).unwrap();
  w1.finish().unwrap();
  let mut w2 = tight.begin_write("dst", "d1").unwrap();
  w2.write_chunk(&[2u8; 400]).unwrap();
  w2.finish().unwrap();
  let err = tight.move_object(&BlobObjectId { container: "src".into(), object: "s1".into() }, &BlobObjectId { container: "dst".into(), object: "d2".into() }).unwrap_err();
  assert!(err.contains("byte quota"), "expected container byte quota error, got: {err}");
  assert!(tight.has_object("src", "s1").unwrap());
  assert!(!tight.has_object("dst", "d2").unwrap());
  assert_eq!((tight.total_bytes(), tight.total_objects()), (800, 2));

  // 5. Concurrent clear & delete_container on container A while concurrently writing to container B
  let dir_conc = TempDir::new("cordis-blob-conc-clear");
  let store = Arc::new(FsBlobBackend::open(dir_conc.path()).unwrap());
  store.create_container("clear_me").unwrap();
  store.create_container("del_me").unwrap();
  store.create_container("writer").unwrap();
  for i in 0..64 {
    let mut w = store.begin_write("clear_me", &format!("f{i}")).unwrap();
    w.write_chunk(&[b'c'; 256]).unwrap();
    w.finish().unwrap();
    let mut w2 = store.begin_write("del_me", &format!("d{i}")).unwrap();
    w2.write_chunk(&[b'd'; 256]).unwrap();
    w2.finish().unwrap();
  }
  let s1 = Arc::clone(&store);
  let s2 = Arc::clone(&store);
  let s3 = Arc::clone(&store);
  let (r1, r2, r3) = tokio::join!(
    tokio::task::spawn_blocking(move || s1.clear("clear_me")),
    tokio::task::spawn_blocking(move || s2.delete_container("del_me")),
    tokio::task::spawn_blocking(move || {
      for i in 0..32 {
        let mut w = s3.begin_write("writer", &format!("w{i}")).unwrap();
        w.write_chunk(&[b'w'; 512]).unwrap();
        w.finish().unwrap();
      }
      Ok::<(), String>(())
    })
  );
  r1.unwrap().unwrap();
  r2.unwrap().unwrap();
  r3.unwrap().unwrap();
  assert_eq!(store.list_objects("clear_me").unwrap().len(), 0);
  assert!(!store.container_exists("del_me").unwrap());
  assert_eq!(store.total_objects(), 32);
  assert_eq!(store.total_bytes(), 32 * 512);
}

#[tokio::test]
async fn wasi_blobstore_zero_length_read_and_postcondition_enforcement() {
  // Compiled WASI component that calls input-stream.read(0), input-stream.blocking-read(0),
  // then blocking-read(16) to verify cursor preservation and zero host panic.
  let mem = mem_mod_wat(8, 32768, "");
  let wat = format!(
    r#"(component
      (import "wasi:io/error@0.2.0" (instance $io-err (export "error" (type $err (sub resource)))))
      (alias export $io-err "error" (type $io-err-ty))
      (import "wasi:io/streams@0.2.0" (instance $io-streams
        (alias outer 1 $io-err-ty (type $e-outer))
        (export "error" (type $e (eq $e-outer)))
        (type $se-def (variant (case "last-operation-failed" (own $e)) (case "closed")))
        (export "stream-error" (type $se (eq $se-def)))
        (export "input-stream" (type $in (sub resource)))
        (export "[method]input-stream.read" (func (param "self" (borrow $in)) (param "len" u64) (result (result (list u8) (error $se)))))
        (export "[method]input-stream.blocking-read" (func (param "self" (borrow $in)) (param "len" u64) (result (result (list u8) (error $se)))))
      ))
      (alias export $io-streams "input-stream" (type $in-ty))
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (alias outer 1 $in-ty (type $in-outer))
        (export "input-stream" (type $in-s (eq $in-outer)))
        (export "incoming-value" (type $iv (sub resource)))
        (export "[static]incoming-value.incoming-value-consume-async" (func (param "this" (own $iv)) (result (result (own $in-s) (error string)))))
      ))
      (alias export $bs-types "incoming-value" (type $iv-ty))
      (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
        (alias outer 1 $iv-ty (type $iv-o))
        (export "incoming-value" (type $iv (eq $iv-o)))
        (export "container" (type $c (sub resource)))
        (export "[method]container.get-data" (func (param "self" (borrow $c)) (param "name" string) (param "start" u64) (param "end" u64) (result (result (own $iv) (error string)))))
      ))
      (alias export $bs-cont "container" (type $c-ty))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (alias outer 1 $c-ty (type $c-o))
        (export "container" (type $c (eq $c-o)))
        (export "get-container" (func (param "name" string) (result (result (own $c) (error string)))))
      ))
      (alias export $io-streams "[method]input-stream.read" (func $f-in-read))
      (alias export $io-streams "[method]input-stream.blocking-read" (func $f-in-bread))
      (alias export $bs-types "[static]incoming-value.incoming-value-consume-async" (func $f-iv-async))
      (alias export $bs-cont "[method]container.get-data" (func $f-c-get))
      (alias export $bs "get-container" (func $f-get))
      {mem}
      (core func $c-in-read (canon lower (func $f-in-read) (memory $memory) (realloc $realloc)))
      (core func $c-in-bread (canon lower (func $f-in-bread) (memory $memory) (realloc $realloc)))
      (core func $c-in-drop (canon resource.drop $in-ty))
      (core func $c-io-edrop (canon resource.drop $io-err-ty))
      (core func $c-iv-async (canon lower (func $f-iv-async) (memory $memory) (realloc $realloc)))
      (core func $c-c-get (canon lower (func $f-c-get) (memory $memory) (realloc $realloc)))
      (core func $c-c-drop (canon resource.drop $c-ty))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 8))
        (import "env" "in-read" (func $in-read (param i32 i64 i32)))
        (import "env" "in-bread" (func $in-bread (param i32 i64 i32)))
        (import "env" "in-drop" (func $in-drop (param i32)))
        (import "env" "io-edrop" (func $io-edrop (param i32)))
        (import "env" "iv-async" (func $iv-async (param i32 i32)))
        (import "env" "c-get" (func $c-get (param i32 i32 i32 i64 i64 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (data (i32.const 1024) "box")
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        ;; Input: object name bytes.
        ;; Output: [r0_tag, r0_len, br0_tag, br0_len_or_err, r1_tag, r1_len, r1_err_kind, post_r0_tag, ...r1_bytes]
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $ap i32) (param $al i32) (result i32)
          (local $c i32) (local $iv i32) (local $is i32) (local $r1_ptr i32) (local $r1_len i32) (local $i i32)
          (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $c (i32.load (i32.const 516)))
          (call $c-get (local.get $c) (local.get $ap) (local.get $al) (i64.const 0) (i64.const 100) (i32.const 512))
          (local.set $iv (i32.load (i32.const 516)))
          (call $iv-async (local.get $iv) (i32.const 512))
          (local.set $is (i32.load (i32.const 516)))
          (call $c-drop (local.get $c))
          ;; 1) read(0)
          (call $in-read (local.get $is) (i64.const 0) (i32.const 512))
          (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 512)))
          (i32.store8 (i32.const 2049) (i32.load (i32.const 520)))
          ;; 2) blocking-read(0)
          (call $in-bread (local.get $is) (i64.const 0) (i32.const 512))
          (i32.store8 (i32.const 2050) (i32.load8_u (i32.const 512)))
          (if (i32.eqz (i32.load8_u (i32.const 512))) (then
            (i32.store8 (i32.const 2051) (i32.load (i32.const 520)))
          ) (else
            (i32.store8 (i32.const 2051) (i32.load8_u (i32.const 516)))
            (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
          ))
          ;; 3) blocking-read(4)
          (call $in-bread (local.get $is) (i64.const 4) (i32.const 512))
          (i32.store8 (i32.const 2052) (i32.load8_u (i32.const 512)))
          (if (i32.eqz (i32.load8_u (i32.const 512))) (then
            (local.set $r1_ptr (i32.load (i32.const 516)))
            (local.set $r1_len (i32.load (i32.const 520)))
            (i32.store8 (i32.const 2053) (local.get $r1_len))
            (i32.store8 (i32.const 2054) (i32.const 255))
            (local.set $i (i32.const 0))
            (block $cp_done (loop $cp
              (br_if $cp_done (i32.ge_u (local.get $i) (local.get $r1_len)))
              (i32.store8 (i32.add (i32.const 2056) (local.get $i)) (i32.load8_u (i32.add (local.get $r1_ptr) (local.get $i))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $cp)
            ))
          ) (else
            (local.set $r1_len (i32.const 0))
            (i32.store8 (i32.const 2053) (i32.const 0))
            ;; stream-error discriminant: 0 = last-operation-failed, 1 = closed
            (i32.store8 (i32.const 2054) (i32.load8_u (i32.const 516)))
            (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
          ))
          ;; Drain remaining bytes until closed, then verify read(0) returns closed (tag=1).
          (block $drain_done (loop $drain
            (call $in-bread (local.get $is) (i64.const 16) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
              (br $drain_done)
            ))
            (br $drain)
          ))
          (call $in-read (local.get $is) (i64.const 0) (i32.const 512))
          (i32.store8 (i32.const 2055) (i32.load8_u (i32.const 512)))
          (call $in-drop (local.get $is))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.add (i32.const 8) (local.get $r1_len)))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "in-read" (func $c-in-read)) (export "in-bread" (func $c-in-bread))
        (export "in-drop" (func $c-in-drop)) (export "io-edrop" (func $c-io-edrop))
        (export "iv-async" (func $c-iv-async)) (export "c-get" (func $c-c-get))
        (export "c-drop" (func $c-c-drop)) (export "get" (func $c-get))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse zero-read component");

  // 1. Both MemoryBlobBackend and FsBlobBackend: non-empty and empty blobs
  let dir = TempDir::new("cordis-blob-zero-wasi");
  for (label, store) in [("memory", BlobStore::new()), ("fs", BlobStore::with_fs(dir.path()).unwrap())] {
    store.create_container("box").unwrap();
    let mut w1 = store.begin_write("box", "hello").unwrap();
    w1.write_chunk(b"hello").unwrap();
    w1.finish().unwrap();
    let w2 = store.begin_write("box", "empty").unwrap();
    w2.finish().unwrap();

    let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["box"]);
    let (_ctx, _fiber, handle) = load_blob_handle(&loader, &format!("blob-zero-{label}"), wasm.clone()).await.unwrap();

    let out = handle.call_service("s", "go", b"hello".to_vec()).await.unwrap();
    assert_eq!(out[0], 0, "{label}: read(0) on open stream must succeed");
    assert_eq!(out[1], 0, "{label}: read(0) must return 0 bytes");
    assert_eq!(out[2], 0, "{label}: blocking-read(0) on open stream must succeed");
    assert_eq!(out[3], 0, "{label}: blocking-read(0) must return 0 bytes");
    assert_eq!(out[4], 0, "{label}: subsequent blocking-read(4) must succeed");
    assert_eq!(&out[8..], b"hell", "{label}: cursor must not advance on zero-length reads");
    assert_eq!(out[7], 1, "{label}: read(0) after EOF must return Closed");

    let empty_out = handle.call_service("s", "go", b"empty".to_vec()).await.unwrap();
    assert_eq!(empty_out[0], 0, "{label}: read(0) on fresh empty blob must not panic");
    assert_eq!(empty_out[1], 0);
    assert_eq!(empty_out[4], 1, "{label}: blocking-read(4) on empty blob must return Closed");
    assert_eq!(empty_out[6], 1, "{label}: stream-error discriminant must be Closed (1)");
    assert_eq!(empty_out[7], 1, "{label}: read(0) on closed empty blob must return Closed");
  }

  // 2. Custom backend violating `chunk.len() <= max_bytes` must fail closed (LastOperationFailed)
  // in both inline (is_blocking = false) and offloaded (is_blocking = true) modes.
  struct OverReturningStream;
  impl BlobReadStream for OverReturningStream {
    fn size(&self) -> u64 {
      1024
    }
    fn read_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
      Ok(Some(vec![0xAA; max_bytes.saturating_add(8)]))
    }
  }
  struct OverReturningBackend {
    blocking: bool,
  }
  impl BlobBackend for OverReturningBackend {
    fn is_blocking(&self) -> bool {
      self.blocking
    }
    impl_stub_blob_backend_defaults!(size: 1024);
    fn open_read(&self, _: &str, _: &str, _: u64, _: u64) -> Result<Box<dyn BlobReadStream>, String> {
      Ok(Box::new(OverReturningStream))
    }
    fn begin_write(&self, _: &str, _: &str) -> Result<Box<dyn BlobWriteStream>, String> {
      Err("unsupported".to_owned())
    }
  }

  for (label, blocking) in [("inline", false), ("blocking", true)] {
    let store = BlobStore::with_backend(OverReturningBackend { blocking });
    let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["box"]);
    let (_ctx, _fiber, handle) = load_blob_handle(&loader, &format!("blob-over-{label}"), wasm.clone()).await.unwrap();
    let out = handle.call_service("s", "go", b"bad".to_vec()).await.unwrap();
    if blocking {
      // Offloaded ready() pre-fetches during blocking-read(0) and fails closed immediately.
      assert_eq!(out[2], 1, "{label}: oversized read_chunk must fail closed on blocking-read(0)");
      assert_eq!(out[3], 0, "{label}: stream-error must be LastOperationFailed (0), got {}", out[3]);
    } else {
      assert_eq!(out[4], 1, "{label}: oversized read_chunk must fail closed on blocking-read(4)");
      assert_eq!(out[6], 0, "{label}: stream-error must be LastOperationFailed (0), got {}", out[6]);
    }
  }
}

#[tokio::test]
async fn wasi_blobstore_fs_delete_container_failed_quota_consistency() {
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(100).with_max_container_bytes(100).with_max_total_bytes(150).with_max_objects_per_container(1).with_max_total_objects(2);
  let dir = TempDir::new("cordis-blob-del-quota");
  let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  backend.create_container("keep").unwrap();
  let mut wk = backend.begin_write("keep", "k.bin").unwrap();
  wk.write_chunk(&[b'k'; 50]).unwrap();
  wk.finish().unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (50, 1));

  // 1. Subdirectory failure (ENOTEMPTY): quota must not leak; container can be recreated and filled to 100%.
  backend.create_container("sub").unwrap();
  let mut w1 = backend.begin_write("sub", "a.bin").unwrap();
  w1.write_chunk(&[b'a'; 100]).unwrap();
  w1.finish().unwrap();
  std::fs::create_dir(dir.path().join("sub").join("nested")).unwrap();
  assert!(backend.delete_container("sub").is_err(), "subdirectory must fail delete_container");
  assert!(!backend.container_exists("sub").unwrap());
  assert_eq!((backend.total_bytes(), backend.total_objects()), (50, 1));
  backend.create_container("sub").unwrap();
  let mut w2 = backend.begin_write("sub", "fresh.bin").unwrap();
  w2.write_chunk(&[b'f'; 100]).unwrap();
  w2.finish().unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (150, 2));
  backend.delete_container("sub").unwrap();
  assert_eq!((backend.total_bytes(), backend.total_objects()), (50, 1));

  // 2. Symlink mid-loop failure: quota must not leak; container can be recreated and filled to 100%.
  #[cfg(unix)]
  {
    let outside = TempDir::new("cordis-blob-del-sym-out");
    let target = outside.path().join("outside.txt");
    std::fs::write(&target, b"secret").unwrap();
    backend.create_container("sym").unwrap();
    let mut ws = backend.begin_write("sym", "s.bin").unwrap();
    ws.write_chunk(&[b's'; 100]).unwrap();
    ws.finish().unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("sym").join("link.txt")).unwrap();
    let err = backend.delete_container("sym").unwrap_err();
    assert!(err.contains("symlink"), "expected symlink error, got: {err}");
    assert!(!backend.container_exists("sym").unwrap());
    assert_eq!((backend.total_bytes(), backend.total_objects()), (50, 1));
    backend.create_container("sym").unwrap();
    let mut ws2 = backend.begin_write("sym", "after.bin").unwrap();
    ws2.write_chunk(&[b's'; 100]).unwrap();
    ws2.finish().unwrap();
    assert_eq!((backend.total_bytes(), backend.total_objects()), (150, 2));
    backend.delete_container("sym").unwrap();
    assert_eq!((backend.total_bytes(), backend.total_objects()), (50, 1));
  }

  // 3. Stale TEMP_PREFIX file during failed delete_container must not corrupt/underflow quota.
  backend.create_container("tmpc").unwrap();
  let mut wt = backend.begin_write("tmpc", "tracked.bin").unwrap();
  wt.write_chunk(&[b't'; 100]).unwrap();
  wt.finish().unwrap();
  std::fs::write(dir.path().join("tmpc").join(".cordis-blob-tmp-stale"), [b'z'; 200]).unwrap();
  std::fs::create_dir(dir.path().join("tmpc").join("blocker")).unwrap();
  let reopened = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  assert_eq!((reopened.total_bytes(), reopened.total_objects()), (150, 2));
  assert!(reopened.delete_container("tmpc").is_err(), "blocker subdir must fail delete_container");
  assert_eq!((reopened.total_bytes(), reopened.total_objects()), (50, 1));
  reopened.create_container("tmpc").unwrap();
  let mut wt2 = reopened.begin_write("tmpc", "new.bin").unwrap();
  wt2.write_chunk(&[b'n'; 100]).unwrap();
  wt2.finish().unwrap();
  assert_eq!((reopened.total_bytes(), reopened.total_objects()), (150, 2));
}

#[tokio::test]
async fn wasi_blobstore_move_object_net_delta_quotas_memory_and_fs() {
  use cordis_package_wasm::BlobObjectId;

  let oid = |c: &str, o: &str| BlobObjectId { container: c.to_owned(), object: o.to_owned() };
  let full_quotas = BlobQuotaConfig::default().with_max_object_bytes(64).with_max_container_bytes(64).with_max_total_bytes(64).with_max_objects_per_container(1).with_max_total_objects(1);
  let cross_quotas = BlobQuotaConfig::default().with_max_object_bytes(64).with_max_container_bytes(64).with_max_total_bytes(128).with_max_objects_per_container(2).with_max_total_objects(2);
  let tight_obj_quotas = BlobQuotaConfig::default().with_max_object_bytes(64).with_max_container_bytes(128).with_max_total_bytes(256).with_max_objects_per_container(1).with_max_total_objects(4);

  let dir_full = TempDir::new("cordis-blob-mv-full");
  let dir_cross = TempDir::new("cordis-blob-mv-cross");
  let dir_tight = TempDir::new("cordis-blob-mv-tight");

  // 1. Same-container rename & self-move at 100% object and byte quota on both Memory and Fs
  for (label, store) in [("memory", BlobStore::with_memory_quotas(full_quotas)), ("fs", BlobStore::with_fs_quotas(dir_full.path(), full_quotas).unwrap())] {
    store.create_container("c").unwrap();
    let mut w = store.begin_write("c", "old.bin").unwrap();
    w.write_chunk(&[7u8; 64]).unwrap();
    w.finish().unwrap();

    // Rename at 100% object + byte quota must succeed
    store.move_object(&oid("c", "old.bin"), &oid("c", "new.bin")).unwrap();
    assert!(!store.has_object("c", "old.bin").unwrap(), "{label}");
    assert_eq!(store.object_info("c", "new.bin").unwrap().size, 64, "{label}");

    // Self-move at 100% quota must succeed; self-move on missing object must fail
    store.move_object(&oid("c", "new.bin"), &oid("c", "new.bin")).unwrap();
    assert!(store.move_object(&oid("c", "missing"), &oid("c", "missing")).is_err(), "{label}");
  }

  // 2. Cross-container move at 100% total quota + overwrite net-delta accounting on both Memory and Fs
  for (label, mem_or_fs) in [("memory", BlobStore::with_memory_quotas(cross_quotas)), ("fs", BlobStore::with_fs_quotas(dir_cross.path(), cross_quotas).unwrap())] {
    mem_or_fs.create_container("a").unwrap();
    mem_or_fs.create_container("b").unwrap();
    for (c, o, data) in [("a", "x", &[1u8; 64][..]), ("b", "y", &[2u8; 40][..])] {
      let mut w = mem_or_fs.begin_write(c, o).unwrap();
      w.write_chunk(data).unwrap();
      w.finish().unwrap();
    }
    // Cross-container overwrite (64B overwrites 40B in b): fits in max_container_bytes=64 and frees 40B + 1 slot!
    mem_or_fs.move_object(&oid("a", "x"), &oid("b", "y")).unwrap();
    assert!(!mem_or_fs.has_object("a", "x").unwrap(), "{label}");
    assert_eq!(mem_or_fs.object_info("b", "y").unwrap().size, 64, "{label}");
    // Now a is empty, b has 64B (1 obj), so we can write a 64B object into a (total = 128B, 2 objs)
    let mut w = mem_or_fs.begin_write("a", "z").unwrap();
    w.write_chunk(&[3u8; 64]).unwrap();
    w.finish().unwrap();
    // Moving a/z -> b/new_obj must fail destination container byte quota (64 + 64 > 64) and leave a/z intact
    let err = mem_or_fs.move_object(&oid("a", "z"), &oid("b", "new_obj")).unwrap_err();
    assert!(err.contains("byte quota"), "{label}: expected byte quota error, got: {err}");
    assert!(mem_or_fs.has_object("a", "z").unwrap(), "{label}: source must remain intact");
    assert!(!mem_or_fs.has_object("b", "new_obj").unwrap(), "{label}: dest must not exist");
  }

  // 3. Destination container max_objects_per_container rejection on both Memory and Fs
  let mem_tight = MemoryBlobBackend::with_quotas(tight_obj_quotas);
  let fs_tight = FsBlobBackend::open_with_quotas(dir_tight.path(), tight_obj_quotas).unwrap();
  for (label, store) in [("memory", BlobStore::with_backend(mem_tight.clone())), ("fs", BlobStore::with_backend(fs_tight))] {
    store.create_container("src").unwrap();
    store.create_container("dst").unwrap();
    let mut w1 = store.begin_write("src", "s").unwrap();
    w1.write_chunk(b"1234").unwrap();
    w1.finish().unwrap();
    let mut w2 = store.begin_write("dst", "d").unwrap();
    w2.write_chunk(b"5678").unwrap();
    w2.finish().unwrap();
    let err = store.move_object(&oid("src", "s"), &oid("dst", "d2")).unwrap_err();
    assert!(err.contains("object quota"), "{label}: expected object quota error, got: {err}");
    assert!(store.has_object("src", "s").unwrap(), "{label}");
    assert!(!store.has_object("dst", "d2").unwrap(), "{label}");
  }
  assert_eq!((mem_tight.total_bytes(), mem_tight.total_objects()), (8, 2));

  // 4. Symlink rejection on FsBlobBackend::move_object (source and destination)
  #[cfg(unix)]
  {
    let dir_sym = TempDir::new("cordis-blob-mv-sym");
    let outside = TempDir::new("cordis-blob-mv-sym-out");
    let target = outside.path().join("escape.txt");
    std::fs::write(&target, b"secret").unwrap();
    let fs_sym = FsBlobBackend::open(dir_sym.path()).unwrap();
    fs_sym.create_container("c").unwrap();
    let mut w = fs_sym.begin_write("c", "legit.bin").unwrap();
    w.write_chunk(b"legit").unwrap();
    w.finish().unwrap();
    std::os::unix::fs::symlink(&target, dir_sym.path().join("c").join("sym_src")).unwrap();
    std::os::unix::fs::symlink(&target, dir_sym.path().join("c").join("sym_dst")).unwrap();
    let err_src = fs_sym.move_object(&oid("c", "sym_src"), &oid("c", "out")).unwrap_err();
    assert!(err_src.contains("symlink"), "expected symlink error on src, got: {err_src}");
    let err_dst = fs_sym.move_object(&oid("c", "legit.bin"), &oid("c", "sym_dst")).unwrap_err();
    assert!(err_dst.contains("symlink"), "expected symlink error on dst, got: {err_dst}");
    assert!(fs_sym.has_object("c", "legit.bin").unwrap());
    assert_eq!((fs_sym.total_bytes(), fs_sym.total_objects()), (5, 1));
  }
}

#[tokio::test]
async fn wasi_blobstore_delete_objects_batch_heap_cap_and_size_metering() {
  // Component exposing two operations:
  // - method == "del": calls container.delete-objects with N empty strings (N = u32 LE in arg)
  // - method == "size": calls get-data + incoming-value.size N times (N = u32 LE in arg)
  let mem = mem_mod_wat(8, 65536, "");
  let wat = format!(
    r#"(component
      (import "wasi:blobstore/types@0.2.0-draft" (instance $bs-types
        (export "incoming-value" (type $iv (sub resource)))
        (export "[method]incoming-value.size" (func (param "self" (borrow $iv)) (result u64)))
      ))
      (alias export $bs-types "incoming-value" (type $iv-ty))
      (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
        (alias outer 1 $iv-ty (type $iv-o))
        (export "incoming-value" (type $iv (eq $iv-o)))
        (export "container" (type $c (sub resource)))
        (export "[method]container.get-data" (func (param "self" (borrow $c)) (param "name" string) (param "start" u64) (param "end" u64) (result (result (own $iv) (error string)))))
        (export "[method]container.delete-objects" (func (param "self" (borrow $c)) (param "names" (list string)) (result (result (error string)))))
      ))
      (alias export $bs-cont "container" (type $c-ty))
      (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
        (alias outer 1 $c-ty (type $c-o))
        (export "container" (type $c (eq $c-o)))
        (export "get-container" (func (param "name" string) (result (result (own $c) (error string)))))
      ))
      (alias export $bs-types "[method]incoming-value.size" (func $f-iv-size))
      (alias export $bs-cont "[method]container.get-data" (func $f-c-get))
      (alias export $bs-cont "[method]container.delete-objects" (func $f-c-dels))
      (alias export $bs "get-container" (func $f-get))
      {mem}
      (core func $c-iv-size (canon lower (func $f-iv-size)))
      (core func $c-iv-drop (canon resource.drop $iv-ty))
      (core func $c-c-get (canon lower (func $f-c-get) (memory $memory) (realloc $realloc)))
      (core func $c-c-dels (canon lower (func $f-c-dels) (memory $memory) (realloc $realloc)))
      (core func $c-c-drop (canon resource.drop $c-ty))
      (core func $c-get (canon lower (func $f-get) (memory $memory) (realloc $realloc)))
      (core module $impl
        (import "env" "memory" (memory 8))
        (import "env" "iv-size" (func $iv-size (param i32) (result i64)))
        (import "env" "iv-drop" (func $iv-drop (param i32)))
        (import "env" "c-get" (func $c-get (param i32 i32 i32 i64 i64 i32)))
        (import "env" "c-dels" (func $c-dels (param i32 i32 i32 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (data (i32.const 1024) "box")
        (data (i32.const 1040) "obj")
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $ap i32) (param $al i32) (result i32)
          (local $c i32) (local $iv i32) (local $n i32) (local $i i32) (local $eptr i32) (local $elen i32)
          (local.set $n (i32.load (local.get $ap)))
          (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $c (i32.load (i32.const 516)))
          (if (i32.eq (i32.load8_u (local.get $mp)) (i32.const 100)) (then
            ;; "del": build list of N empty strings (8 bytes each: ptr=1024, len=0) at offset 8192
            (local.set $i (i32.const 0))
            (block $b_done (loop $b_lp
              (br_if $b_done (i32.ge_u (local.get $i) (local.get $n)))
              (i32.store (i32.add (i32.const 8192) (i32.mul (local.get $i) (i32.const 8))) (i32.const 1024))
              (i32.store (i32.add (i32.const 8196) (i32.mul (local.get $i) (i32.const 8))) (i32.const 0))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $b_lp)
            ))
            (call $c-dels (local.get $c) (i32.const 8192) (local.get $n) (i32.const 512))
            (call $c-drop (local.get $c))
            (if (i32.eqz (i32.load8_u (i32.const 512))) (then
              (i32.store8 (i32.const 2048) (i32.const 0))
              (i32.store (i32.const 256) (i32.const 0))
              (i32.store (i32.const 260) (i32.const 2048))
              (i32.store (i32.const 264) (i32.const 1))
              (return (i32.const 256))
            ))
            (local.set $eptr (i32.load (i32.const 516)))
            (local.set $elen (i32.load (i32.const 520)))
            (i32.store8 (i32.const 2048) (i32.const 1))
            (local.set $i (i32.const 0))
            (block $e_done (loop $e_lp
              (br_if $e_done (i32.ge_u (local.get $i) (local.get $elen)))
              (i32.store8 (i32.add (i32.const 2049) (local.get $i)) (i32.load8_u (i32.add (local.get $eptr) (local.get $i))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $e_lp)
            ))
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 2048))
            (i32.store (i32.const 264) (i32.add (i32.const 1) (local.get $elen)))
            (return (i32.const 256))
          ))
          ;; "size": open incoming-value and call incoming-value.size N times
          (call $c-get (local.get $c) (i32.const 1040) (i32.const 3) (i64.const 0) (i64.const 10) (i32.const 512))
          (local.set $iv (i32.load (i32.const 516)))
          (local.set $i (i32.const 0))
          (block $s_done (loop $s_lp
            (br_if $s_done (i32.ge_u (local.get $i) (local.get $n)))
            (drop (call $iv-size (local.get $iv)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $s_lp)
          ))
          (call $iv-drop (local.get $iv))
          (call $c-drop (local.get $c))
          (i32.store8 (i32.const 2048) (i32.const 0))
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (i32.const 2048))
          (i32.store (i32.const 264) (i32.const 1))
          (i32.const 256)
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "iv-size" (func $c-iv-size)) (export "iv-drop" (func $c-iv-drop))
        (export "c-get" (func $c-c-get)) (export "c-dels" (func $c-c-dels))
        (export "c-drop" (func $c-c-drop)) (export "get" (func $c-get))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse batch-heap-size component");
  let store = BlobStore::new();
  store.create_container("box").unwrap();
  let mut w = store.begin_write("box", "obj").unwrap();
  w.write_chunk(b"hello").unwrap();
  w.finish().unwrap();

  // 1. Empty list succeeds; > max_batch_items empty strings is rejected before lifting
  let loader = default_loader().with_blob_store(store.clone()).with_allowed_blob_containers(["box"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-batch-cap", wasm.clone()).await.unwrap();
  assert_eq!(handle.call_service("s", "del", 0u32.to_le_bytes().to_vec()).await.unwrap(), vec![0]);
  let over_batch = handle.call_service("s", "del", 1025u32.to_le_bytes().to_vec()).await.unwrap();
  assert_eq!(over_batch[0], 1, "exceeding max_batch_items must return error");
  let msg = String::from_utf8_lossy(&over_batch[1..]);
  assert!(msg.contains("batch size"), "expected batch size error, got: {msg}");

  // 2. HostHeapBudget exhaustion in delete-objects returns error and releases reservation cleanly
  let tight_heap = WasmResourceLimits { max_wasi_http_host_bytes: 512, ..WasmResourceLimits::default() };
  let heap_loader = permissive_loader(tight_heap).with_blob_store(store.clone()).with_allowed_blob_containers(["box"]);
  let (_ctx2, _fiber2, heap_handle) = load_blob_handle(&heap_loader, "blob-heap-del", wasm.clone()).await.unwrap();
  let over_heap = heap_handle.call_service("s", "del", 64u32.to_le_bytes().to_vec()).await.unwrap();
  assert_eq!(over_heap[0], 1, "exceeding HostHeapBudget in delete-objects must return error");
  let heap_msg = String::from_utf8_lossy(&over_heap[1..]);
  assert!(heap_msg.contains("host heap budget"), "expected host heap budget error, got: {heap_msg}");
  // Subsequent empty-list call still succeeds (no leaked reservation)
  assert_eq!(heap_handle.call_service("s", "del", 0u32.to_le_bytes().to_vec()).await.unwrap(), vec![0]);

  // 3. incoming-value.size must trap when max_host_calls is exhausted
  let call_limits = WasmResourceLimits { max_host_calls: Some(5), ..WasmResourceLimits::default() };
  let call_loader = permissive_loader(call_limits).with_blob_store(store).with_allowed_blob_containers(["box"]);
  let (_ctx3, _fiber3, call_handle) = load_blob_handle(&call_loader, "blob-size-trap", wasm).await.unwrap();
  let trap_res = call_handle.call_service("s", "size", 20u32.to_le_bytes().to_vec()).await;
  assert!(trap_res.is_err(), "incoming-value.size must trap when max_host_calls is exhausted");
}

#[test]
fn wasi_blobstore_fs_reopen_rebuilds_quota_totals() {
  let dir = TempDir::new("cordis-blob-reopen-quotas");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(64).with_max_container_bytes(40).with_max_total_bytes(50).with_max_objects_per_container(3).with_max_total_objects(4);

  {
    let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
    backend.create_container("c1").unwrap();
    backend.create_container("c2").unwrap();
    let mut w1 = backend.begin_write("c1", "a.bin").unwrap();
    w1.write_chunk(&[b'a'; 10]).unwrap();
    w1.finish().unwrap();
    let mut w2 = backend.begin_write("c1", "b.bin").unwrap();
    w2.write_chunk(&[b'b'; 20]).unwrap();
    w2.finish().unwrap();
    let mut w3 = backend.begin_write("c2", "c.bin").unwrap();
    w3.write_chunk(&[b'c'; 15]).unwrap();
    w3.finish().unwrap();
    assert_eq!(backend.total_bytes(), 45);
    assert_eq!(backend.total_objects(), 3);
  }

  // Plant stray temp files/dirs that open_with_quotas must sweep on reopen while rebuilding totals.
  let stray_tmp_file = dir.path().join("c1").join(".cordis-blob-tmp-stray");
  let stray_tombstone = dir.path().join(".cordis-blob-tmp-del-99");
  std::fs::write(&stray_tmp_file, [0u8; 99]).unwrap();
  std::fs::create_dir(&stray_tombstone).unwrap();
  std::fs::write(stray_tombstone.join("stale.bin"), [1u8; 16]).unwrap();

  let reopened = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  assert_eq!(reopened.total_bytes(), 45, "reopened backend must rebuild exact total_bytes");
  assert_eq!(reopened.total_objects(), 3, "reopened backend must rebuild exact total_objects");
  assert!(!stray_tmp_file.exists(), "open_with_quotas must remove orphaned .cordis-blob-tmp-* files");
  assert!(!stray_tombstone.exists(), "open_with_quotas must remove orphaned .cordis-blob-tmp-del-* directories");

  // Container c1 already has 30/40 bytes; writing 11 bytes must exceed c1 byte quota (40).
  let mut over_c = reopened.begin_write("c1", "d.bin").unwrap();
  let err_c = over_c.write_chunk(&[b'd'; 11]).unwrap_err();
  assert!(err_c.contains("blob container \"c1\" byte quota (40 bytes) exceeded"), "unexpected container quota error: {err_c}");
  drop(over_c);

  // Total is 45/50 bytes; writing 6 bytes into c2 must exceed total byte quota (50).
  let mut over_t = reopened.begin_write("c2", "e.bin").unwrap();
  let err_t = over_t.write_chunk(&[b'e'; 6]).unwrap_err();
  assert!(err_t.contains("blob store total byte quota (50 bytes) exceeded"), "unexpected total quota error: {err_t}");
  drop(over_t);

  // Writing 5 bytes into c2 fits exactly (50/50 bytes, 4/4 objects), and a 5th object hits total object quota.
  let mut fit = reopened.begin_write("c2", "fit.bin").unwrap();
  fit.write_chunk(&[b'f'; 5]).unwrap();
  fit.finish().unwrap();
  assert_eq!(reopened.total_bytes(), 50);
  assert_eq!(reopened.total_objects(), 4);

  let err_obj = reopened.begin_write("c2", "extra.bin").err().unwrap();
  assert!(err_obj.contains("blob store total object quota (4) exceeded"), "unexpected total object quota error: {err_obj}");
}

#[cfg(unix)]
#[test]
fn wasi_blobstore_fs_delete_container_and_clear_reject_symlinks() {
  let dir = TempDir::new("cordis-blob-sym-del-clear");
  let outside = TempDir::new("cordis-blob-sym-outside");
  let secret = outside.path().join("secret.txt");
  std::fs::write(&secret, b"keep-me").unwrap();

  let backend = FsBlobBackend::open(dir.path()).unwrap();

  // 1. Symlink container itself is rejected by both clear and delete_container.
  std::os::unix::fs::symlink(outside.path(), dir.path().join("sym_container")).unwrap();
  let err_clear_c = backend.clear("sym_container").unwrap_err();
  assert!(err_clear_c.contains("symlink confinement violation"), "expected symlink violation on clear, got: {err_clear_c}");
  let err_del_c = backend.delete_container("sym_container").unwrap_err();
  assert!(err_del_c.contains("symlink confinement violation"), "expected symlink violation on delete_container, got: {err_del_c}");
  assert_eq!(std::fs::read(&secret).unwrap(), b"keep-me");

  // 2. Container containing a symlink entry is rejected by clear.
  backend.create_container("has_sym_clear").unwrap();
  std::os::unix::fs::symlink(&secret, dir.path().join("has_sym_clear").join("link.txt")).unwrap();
  let err_clear_entry = backend.clear("has_sym_clear").unwrap_err();
  assert!(err_clear_entry.contains("contains symlink entry; refusing clear"), "expected symlink entry refusal on clear, got: {err_clear_entry}");
  assert_eq!(std::fs::read(&secret).unwrap(), b"keep-me");

  // 3. Container containing a symlink entry is rejected by delete_container.
  backend.create_container("has_sym_del").unwrap();
  std::os::unix::fs::symlink(&secret, dir.path().join("has_sym_del").join("link.txt")).unwrap();
  let err_del_entry = backend.delete_container("has_sym_del").unwrap_err();
  assert!(err_del_entry.contains("contains symlink entry; refusing deletion"), "expected symlink entry refusal on delete_container, got: {err_del_entry}");
  assert_eq!(std::fs::read(&secret).unwrap(), b"keep-me");
}

#[test]
fn wasi_blobstore_fs_rejects_reserved_temp_prefix() {
  let dir = TempDir::new("cordis-blob-temp-prefix");
  let backend = FsBlobBackend::open(dir.path()).unwrap();
  backend.create_container("box").unwrap();

  let tmp_c = ".cordis-blob-tmp-container";
  let tmp_o = ".cordis-blob-tmp-object";
  let assert_reserved = |res: Result<(), String>, op: &str| {
    let err = res.unwrap_err();
    assert!(err.contains("reserved temporary prefix"), "{op}: expected reserved temporary prefix error, got: {err}");
  };

  assert_reserved(backend.create_container(tmp_c), "create_container");
  assert_reserved(backend.get_container_info(tmp_c).map(|_| ()), "get_container_info");
  assert_reserved(backend.delete_container(tmp_c), "delete_container");
  assert_reserved(backend.container_exists(tmp_c).map(|_| ()), "container_exists");
  assert_reserved(backend.list_objects(tmp_c).map(|_| ()), "list_objects");
  assert_reserved(backend.clear(tmp_c), "clear");
  assert_reserved(backend.has_object("box", tmp_o).map(|_| ()), "has_object");
  assert_reserved(backend.object_info("box", tmp_o).map(|_| ()), "object_info");
  assert_reserved(backend.open_read("box", tmp_o, 0, 10).map(|_| ()), "open_read");
  assert_reserved(backend.begin_write("box", tmp_o).map(|_| ()), "begin_write");
  assert_reserved(backend.delete_object("box", tmp_o), "delete_object");
  assert_reserved(
    backend.move_object(&cordis_package_wasm::BlobObjectId { container: "box".into(), object: tmp_o.into() }, &cordis_package_wasm::BlobObjectId { container: "box".into(), object: "ok".into() }),
    "move_object src",
  );
  assert_reserved(
    backend.move_object(&cordis_package_wasm::BlobObjectId { container: "box".into(), object: "ok".into() }, &cordis_package_wasm::BlobObjectId { container: "box".into(), object: tmp_o.into() }),
    "move_object dest",
  );
}

#[tokio::test]
async fn wasi_blobstore_outgoing_value_double_write_and_post_finish_errors() {
  // Minimal WAT component exercising OutgoingBlobState lifecycle error branches:
  // - "double_bind": calls container.write-data twice on the same outgoing-value
  // - "finish_unbound": calls outgoing-value.finish without write-data
  // - "double_body": calls outgoing-value-write-body twice on the same outgoing-value
  // - "post_finish": opens output-stream, binds write-data, finishes outgoing-value, then writes to output-stream
  let mem = mem_mod_wat(8, 65536, "");
  let preamble = wat_blobstore_write_preamble(&mem, true);
  let wat = format!(
    r#"(component
{preamble}
      (core module $impl
        (import "env" "memory" (memory 8))
        (import "env" "out-write" (func $out-write (param i32 i32 i32 i32)))
        (import "env" "out-drop" (func $out-drop (param i32)))
        (import "env" "io-edrop" (func $io-edrop (param i32)))
        (import "env" "ov-new" (func $ov-new (result i32)))
        (import "env" "ov-body" (func $ov-body (param i32 i32)))
        (import "env" "ov-fin" (func $ov-fin (param i32 i32)))
        (import "env" "ov-drop" (func $ov-drop (param i32)))
        (import "env" "c-write" (func $c-write (param i32 i32 i32 i32 i32)))
        (import "env" "c-drop" (func $c-drop (param i32)))
        (import "env" "get" (func $get (param i32 i32 i32)))
        (data (i32.const 1024) "box")
        (data (i32.const 1040) "obj1")
        (data (i32.const 1056) "obj2")
        (data (i32.const 1072) "late")
        (func (export "apply") (param i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) {OK_UNIT_WAT})
        (func (export "dispose"))
        (func $ret-bytes (param $p i32) (param $l i32) (result i32)
          (i32.store (i32.const 256) (i32.const 0))
          (i32.store (i32.const 260) (local.get $p))
          (i32.store (i32.const 264) (local.get $l))
          (i32.const 256)
        )
        (func $ret-err (param $p i32) (param $l i32) (result i32)
          (i32.store8 (i32.const 2048) (i32.const 1))
          (memory.copy (i32.const 2049) (local.get $p) (local.get $l))
          (call $ret-bytes (i32.const 2048) (i32.add (i32.const 1) (local.get $l)))
        )
        (func (export "on-call") (param $sp i32) (param $sl i32) (param $mp i32) (param $ml i32) (param $ap i32) (param $al i32) (result i32)
          (local $m0 i32) (local $c i32) (local $ov i32) (local $os i32)
          (local.set $m0 (i32.load8_u (local.get $mp)))
          ;; "double_bind" (m0='d', ml=11)
          (if (i32.and (i32.eq (local.get $m0) (i32.const 100)) (i32.eq (local.get $ml) (i32.const 11))) (then
            (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
            (local.set $c (i32.load (i32.const 516)))
            (local.set $ov (call $ov-new))
            (call $c-write (local.get $c) (i32.const 1040) (i32.const 4) (local.get $ov) (i32.const 512))
            (call $c-write (local.get $c) (i32.const 1056) (i32.const 4) (local.get $ov) (i32.const 512))
            (call $ov-drop (local.get $ov))
            (call $c-drop (local.get $c))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (return (call $ret-bytes (i32.const 2048) (i32.const 1)))
          ))
          ;; "finish_unbound" (m0='f')
          (if (i32.eq (local.get $m0) (i32.const 102)) (then
            (local.set $ov (call $ov-new))
            (call $ov-fin (local.get $ov) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (return (call $ret-err (i32.load (i32.const 516)) (i32.load (i32.const 520))))
            ))
            (i32.store8 (i32.const 2048) (i32.const 0))
            (return (call $ret-bytes (i32.const 2048) (i32.const 1)))
          ))
          ;; "double_body" (m0='d', ml=11? no ml=11 is double_bind, "double_body" is also 11; use "body2" m0='b')
          (if (i32.eq (local.get $m0) (i32.const 98)) (then
            (local.set $ov (call $ov-new))
            (call $ov-body (local.get $ov) (i32.const 512))
            (local.set $os (i32.load (i32.const 516)))
            (call $ov-body (local.get $ov) (i32.const 544))
            (call $out-drop (local.get $os))
            (call $ov-drop (local.get $ov))
            (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 544)))
            (return (call $ret-bytes (i32.const 2048) (i32.const 1)))
          ))
          ;; "post_finish" (m0='p'): write-data, open body stream, finish ov, then write to stream -> expects StreamError::Closed (tag=1)
          (call $get (i32.const 1024) (i32.const 3) (i32.const 512))
          (local.set $c (i32.load (i32.const 516)))
          (local.set $ov (call $ov-new))
          (call $c-write (local.get $c) (i32.const 1040) (i32.const 4) (local.get $ov) (i32.const 512))
          (call $ov-body (local.get $ov) (i32.const 512))
          (local.set $os (i32.load (i32.const 516)))
          (call $ov-fin (local.get $ov) (i32.const 512))
          (call $out-write (local.get $os) (i32.const 1072) (i32.const 4) (i32.const 544))
          (if (i32.and (i32.ne (i32.load8_u (i32.const 544)) (i32.const 0)) (i32.eqz (i32.load8_u (i32.const 548)))) (then
            (call $io-edrop (i32.load (i32.const 552)))
          ))
          (call $out-drop (local.get $os))
          (call $c-drop (local.get $c))
          (i32.store8 (i32.const 2048) (i32.load8_u (i32.const 544)))
          (i32.store8 (i32.const 2049) (i32.load8_u (i32.const 548)))
          (call $ret-bytes (i32.const 2048) (i32.const 2))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory))
        (export "out-write" (func $c-out-write)) (export "out-drop" (func $c-out-drop)) (export "io-edrop" (func $c-io-edrop))
        (export "ov-new" (func $c-ov-new)) (export "ov-body" (func $c-ov-body)) (export "ov-fin" (func $c-ov-fin)) (export "ov-drop" (func $c-ov-drop))
        (export "c-write" (func $c-c-write)) (export "c-drop" (func $c-c-drop)) (export "get" (func $c-get))
      ))))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  );
  let wasm = wat::parse_str(&wat).expect("parse outgoing-state component");
  let dir = TempDir::new("cordis-blob-outgoing-state");
  let store = BlobStore::with_fs(dir.path()).unwrap();
  store.create_container("box").unwrap();
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["box"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-outgoing-state", wasm).await.unwrap();

  let dbl_bind = handle.call_service("s", "double_bind", Vec::new()).await.unwrap();
  assert_eq!(dbl_bind[0], 1);
  let dbl_msg = String::from_utf8_lossy(&dbl_bind[1..]);
  assert!(dbl_msg.contains("outgoing-value already bound to a write-data operation"), "unexpected double-bind error: {dbl_msg}");

  let fin_unbound = handle.call_service("s", "finish_unbound", Vec::new()).await.unwrap();
  assert_eq!(fin_unbound[0], 1);
  let fin_msg = String::from_utf8_lossy(&fin_unbound[1..]);
  assert!(fin_msg.contains("outgoing-value was not bound to a write-data operation"), "unexpected finish-unbound error: {fin_msg}");

  let dbl_body = handle.call_service("s", "body2", Vec::new()).await.unwrap();
  assert_eq!(dbl_body, vec![1], "second outgoing-value-write-body must return Err(())");

  let post_fin = handle.call_service("s", "post_finish", Vec::new()).await.unwrap();
  assert_eq!(post_fin, vec![1, 1], "write to output-stream after outgoing-value.finish must return Err(StreamError::Closed)");
}

fn build_sdk_blobstore_component(crate_name: &str, lib_rs: &str) -> Vec<u8> {
  crate::common::build_sdk_wasm32_wasip2_component(crate_name, &["wasi-cloud"], lib_rs)
}

#[tokio::test]
async fn wasi_blobstore_sdk_wasm32_wasip2_streaming_against_fs_backend() {
  let wasm = build_sdk_blobstore_component(
    "sdk-blobstore-stream-guest",
    r#"
use cordis_package_sdk::{ConfigEncoding, CordisPlugin, export_plugin, provide};
use cordis_package_sdk::wasi_cloud::blobstore::{Container, OutgoingValue};

struct BlobSdkGuest;
impl CordisPlugin for BlobSdkGuest {
  type Config = ();
  const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Raw;
  fn apply(_cfg: Self::Config) -> Result<(), String> {
    provide("blob_sdk", |method, payload| match method {
      "stream_roundtrip" => {
        let c = Container::get("sdk-fs").map_err(|e| e.to_string())?;
        let mut writer = c.write_stream("streamed.bin").map_err(|e| e.to_string())?;
        for chunk in payload.chunks(4096) {
          writer.write_chunk(chunk).map_err(|e| e.to_string())?;
        }
        writer.flush().map_err(|e| e.to_string())?;
        writer.finish().map_err(|e| e.to_string())?;

        let incoming = c.get_data("streamed.bin", 0, u64::MAX).map_err(|e| e.to_string())?;
        let expected_size = incoming.size();
        let mut stream = incoming.into_stream().map_err(|e| e.to_string())?;
        let mut read_back = Vec::new();
        while let Some(chunk) = stream.next_chunk(2048).map_err(|e| e.to_string())? {
          read_back.extend_from_slice(&chunk);
        }
        if read_back.len() as u64 != expected_size {
          return Err(format!("size mismatch: {} != {expected_size}", read_back.len()));
        }
        Ok(read_back)
      }
      "helpers_and_double_write" => {
        let c = Container::get("sdk-fs").map_err(|e| e.to_string())?;
        c.put_bytes("note.txt", b"hello-sdk-fs").map_err(|e| e.to_string())?;
        let text = c.get_string("note.txt").map_err(|e| e.to_string())?;
        let names = c.list_all_objects().map_err(|e| e.to_string())?;

        // Double write_data on the same OutgoingValue must fail with exact host error.
        let out = OutgoingValue::new().map_err(|e| e.to_string())?;
        c.write_data("dup1.bin", &out).map_err(|e| e.to_string())?;
        let dup_err = match c.write_data("dup2.bin", &out) {
          Ok(()) => return Err("expected second write_data to fail".into()),
          Err(e) => e.to_string(),
        };
        Ok(format!("{text}|{}|{dup_err}", names.join(",")).into_bytes())
      }
      other => Err(format!("unknown method {other}")),
    })
    .map_err(|e| e.to_string())
  }
}
export_plugin!(BlobSdkGuest);
"#,
  );

  let dir = TempDir::new("cordis-blob-sdk-fs");
  let store = BlobStore::with_fs(dir.path()).unwrap();
  store.create_container("sdk-fs").unwrap();

  let limits = WasmResourceLimits { max_payload_bytes: 256 * 1024, max_wasi_http_host_bytes: 512 * 1024, max_host_calls: Some(4096), initial_fuel: Some(100_000_000), ..WasmResourceLimits::default() };
  let loader = permissive_loader(limits).with_blob_store(store.clone()).with_allowed_blob_containers(["sdk-fs"]).with_allowed_provides(["blob_sdk"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-sdk-guest", wasm).await.unwrap();

  // Stream 100 KiB payload in 4 KiB write chunks and 2 KiB read chunks against FsBlobBackend.
  let payload: Vec<u8> = (0..100_000usize).map(|i| ((i.wrapping_mul(31) ^ (i >> 3)) & 0xFF) as u8).collect();
  let echoed = handle.call_service("blob_sdk", "stream_roundtrip", payload.clone()).await.unwrap();
  assert_eq!(echoed, payload, "SDK streaming roundtrip against FsBlobBackend must match byte-for-byte");
  assert_eq!(store.object_info("sdk-fs", "streamed.bin").unwrap().size, payload.len() as u64);

  let summary = String::from_utf8(handle.call_service("blob_sdk", "helpers_and_double_write", Vec::new()).await.unwrap()).unwrap();
  assert!(summary.starts_with("hello-sdk-fs|note.txt,streamed.bin|"), "unexpected helper summary: {summary}");
  assert!(summary.contains("outgoing-value already bound to a write-data operation"), "expected double write_data error, got: {summary}");
}

#[test]
fn fs_blob_delete_and_recreate_with_open_write_stream_preserves_quotas() {
  let dir = TempDir::new("cordis-blob-fs-gen-race");
  let quotas =
    BlobQuotaConfig { max_containers: 4, max_objects_per_container: 8, max_total_objects: 8, max_object_bytes: 128, max_container_bytes: 128, max_total_bytes: 128, max_in_flight_streams: 2 };
  let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).expect("open fs blob backend");

  // 1. Delete container while a write stream is open -> delete succeeds, stale write/finish fail, quotas return to 0.
  backend.create_container("ephemeral").expect("create ephemeral");
  let mut stale = backend.begin_write("ephemeral", "obj1").expect("begin_write");
  stale.write_chunk(b"hello-world").expect("write_chunk");
  backend.delete_container("ephemeral").expect("delete_container with open stream must succeed");
  let chunk_err = stale.write_chunk(b"more").expect_err("write_chunk after container delete must fail");
  assert!(chunk_err.contains("does not exist"), "unexpected write_chunk error: {chunk_err}");
  let fin_err = stale.finish().expect_err("finish after container delete must fail");
  assert!(fin_err.contains("does not exist"), "unexpected finish error: {fin_err}");
  assert_eq!(backend.total_bytes(), 0);
  assert_eq!(backend.total_objects(), 0);

  // Verify in-flight byte and stream quotas were fully released by writing a full max_total_bytes object.
  backend.create_container("fresh").expect("create fresh");
  let mut full = backend.begin_write("fresh", "full.bin").expect("begin full write");
  full.write_chunk(&[b'x'; 128]).expect("write full quota");
  full.finish().expect("finish full write");
  assert_eq!(backend.total_bytes(), 128);
  assert_eq!(backend.total_objects(), 1);
  backend.delete_container("fresh").expect("delete fresh");
  assert_eq!(backend.total_bytes(), 0);
  assert_eq!(backend.total_objects(), 0);

  // 2. Delete and recreate container with the same name while a stale write stream is open.
  backend.create_container("reused").expect("create reused");
  let mut stale2 = backend.begin_write("reused", "stale.txt").expect("begin stale2");
  stale2.write_chunk(b"stale-payload").expect("write stale2");
  backend.delete_container("reused").expect("delete reused");
  backend.create_container("reused").expect("recreate reused");

  let mut live = backend.begin_write("reused", "fresh.txt").expect("begin live");
  live.write_chunk(b"ok").expect("write live");
  live.finish().expect("finish live");

  let stale2_err = stale2.finish().expect_err("stale finish must fail against recreated container");
  assert!(stale2_err.contains("does not exist"), "unexpected stale2 finish error: {stale2_err}");
  assert_eq!(backend.list_objects("reused").expect("list reused"), vec!["fresh.txt".to_owned()]);
  assert!(!backend.has_object("reused", "stale.txt").expect("has stale"));
  assert_eq!(backend.total_objects(), 1);
  assert_eq!(backend.total_bytes(), 2);

  // 3. Dropping a stale stream after delete+recreate must not corrupt the recreated container's in-flight bytes.
  let mut stale3 = backend.begin_write("reused", "drop.txt").expect("begin stale3");
  stale3.write_chunk(b"1234567890").expect("write stale3");
  backend.delete_container("reused").expect("delete reused 2");
  backend.create_container("reused").expect("recreate reused 2");
  let mut live2 = backend.begin_write("reused", "live2.txt").expect("begin live2");
  live2.write_chunk(&[b'y'; 100]).expect("write live2");
  drop(stale3);
  live2.write_chunk(&[b'z'; 28]).expect("write remaining 28 bytes up to 128");
  live2.finish().expect("finish live2");
  assert_eq!(backend.total_bytes(), 128);
  assert_eq!(backend.total_objects(), 1);
}

#[test]
fn wasi_blobstore_fs_delete_container_with_open_write_stream_succeeds_and_rejects_stale_finish() {
  let dir = TempDir::new("cordis-blob-gen-del");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(1024).with_max_container_bytes(1024).with_max_total_bytes(1024).with_max_in_flight_streams(2);
  let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  backend.create_container("box").unwrap();

  let mut stream = backend.begin_write("box", "item.bin").unwrap();
  stream.write_chunk(b"in-flight-data").unwrap();

  // Deleting the container while the stream is open must succeed cleanly.
  backend.delete_container("box").unwrap();
  assert!(!backend.container_exists("box").unwrap());

  // Further writes and finish on the stale stream must fail with container-does-not-exist.
  let chunk_err = stream.write_chunk(b"more").unwrap_err();
  assert!(chunk_err.contains("does not exist"), "unexpected stale write_chunk error: {chunk_err}");
  let fin_err = stream.finish().unwrap_err();
  assert!(fin_err.contains("does not exist"), "unexpected stale finish error: {fin_err}");

  // Quotas and in-flight stream counters must return to zero.
  assert_eq!(backend.total_bytes(), 0);
  assert_eq!(backend.total_objects(), 0);
  backend.create_container("box2").unwrap();
  let mut w1 = backend.begin_write("box2", "a.bin").unwrap();
  let mut w2 = backend.begin_write("box2", "b.bin").unwrap();
  w1.write_chunk(&[b'a'; 512]).unwrap();
  w2.write_chunk(&[b'b'; 512]).unwrap();
  w1.finish().unwrap();
  w2.finish().unwrap();
  assert_eq!(backend.total_bytes(), 1024);
  assert_eq!(backend.total_objects(), 2);
}

#[test]
fn wasi_blobstore_fs_recreate_container_isolates_stale_write_stream_and_quotas() {
  let dir = TempDir::new("cordis-blob-gen-recreate");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(1024).with_max_container_bytes(64).with_max_total_bytes(128).with_max_objects_per_container(2);
  let backend = FsBlobBackend::open_with_quotas(dir.path(), quotas).unwrap();
  backend.create_container("box").unwrap();

  let mut stale = backend.begin_write("box", "stale.bin").unwrap();
  stale.write_chunk(&[b's'; 32]).unwrap();

  // Delete and immediately recreate a container with the same name.
  backend.delete_container("box").unwrap();
  backend.create_container("box").unwrap();

  // Write a real object into the recreated container.
  let mut fresh = backend.begin_write("box", "fresh.bin").unwrap();
  fresh.write_chunk(&[b'f'; 40]).unwrap();
  fresh.finish().unwrap();
  assert_eq!(backend.total_bytes(), 40);
  assert_eq!(backend.total_objects(), 1);

  // Stale stream must fail both write_chunk and finish without corrupting the recreated container.
  let stale_err = stale.finish().unwrap_err();
  assert!(stale_err.contains("does not exist"), "expected stale container error, got: {stale_err}");

  assert_eq!(backend.list_objects("box").unwrap(), vec!["fresh.bin".to_owned()]);
  assert_eq!(backend.total_bytes(), 40);
  assert_eq!(backend.total_objects(), 1);

  // Remaining container quota is 24 bytes (64 - 40); writing 24 bytes must succeed, 25 must fail.
  let mut fit = backend.begin_write("box", "fit.bin").unwrap();
  fit.write_chunk(&[b'g'; 24]).unwrap();
  fit.finish().unwrap();
  assert_eq!(backend.total_bytes(), 64);
  assert_eq!(backend.total_objects(), 2);
}

#[cfg(unix)]
const BLOB_SIGKILL_MODE_ENV: &str = "CORDIS_BLOB_SIGKILL_MODE";
#[cfg(unix)]
const BLOB_SIGKILL_ROOT_ENV: &str = "CORDIS_BLOB_SIGKILL_ROOT";

#[cfg(unix)]
#[test]
#[ignore = "subprocess helper invoked by FsBlobBackend SIGKILL crash tests via CORDIS_BLOB_SIGKILL_MODE"]
fn wasi_blobstore_fs_sigkill_child_worker() {
  use cordis_package_wasm::BlobObjectId;
  use std::io::Write as _;

  let mode = std::env::var(BLOB_SIGKILL_MODE_ENV).expect("BLOB_SIGKILL_MODE_ENV");
  let root = std::env::var(BLOB_SIGKILL_ROOT_ENV).expect("BLOB_SIGKILL_ROOT_ENV");
  let backend = FsBlobBackend::open(&root).expect("open FsBlobBackend in child");
  let mut stdout = std::io::stdout();

  match mode.as_str() {
    "write" => {
      backend.create_container("data").expect("create data");
      for slot in 0..4usize {
        let mut w = backend.begin_write("data", &format!("obj_{slot:02}.bin")).expect("init write");
        w.write_chunk(&[b'A'; 65_536]).expect("init chunk");
        w.finish().expect("init finish");
      }
      writeln!(stdout, "ROUND 0").expect("stdout");
      stdout.flush().expect("flush");
      for round in 1usize..=usize::MAX {
        let fill = b'A' + (round % 26) as u8;
        let chunk = [fill; 4096];
        for slot in 0..4usize {
          let mut w = backend.begin_write("data", &format!("obj_{slot:02}.bin")).expect("write begin");
          for _ in 0..64 {
            w.write_chunk(&chunk).expect("write chunk");
          }
          w.finish().expect("write finish");
        }
        writeln!(stdout, "ROUND {round}").expect("stdout");
        stdout.flush().expect("flush");
      }
    }
    "copy" => {
      backend.create_container("src").expect("create src");
      backend.create_container("dst").expect("create dst");
      for slot in 0..3usize {
        let fill = b'a' + slot as u8;
        let mut w = backend.begin_write("src", &format!("src_{slot:02}.bin")).expect("src write");
        for _ in 0..64 {
          w.write_chunk(&[fill; 4096]).expect("src chunk");
        }
        w.finish().expect("src finish");
      }
      writeln!(stdout, "ROUND 0").expect("stdout");
      stdout.flush().expect("flush");
      for round in 1usize..=usize::MAX {
        for slot in 0..3usize {
          let src = BlobObjectId { container: "src".to_owned(), object: format!("src_{slot:02}.bin") };
          let dst = BlobObjectId { container: "dst".to_owned(), object: format!("dst_{slot:02}.bin") };
          backend.copy_object(&src, &dst).expect("copy_object");
        }
        writeln!(stdout, "ROUND {round}").expect("stdout");
        stdout.flush().expect("flush");
      }
    }
    "move" => {
      backend.create_container("src").expect("create src");
      backend.create_container("dst").expect("create dst");
      for slot in 0..12usize {
        let fill = b'0' + (slot % 10) as u8;
        let mut w = backend.begin_write("src", &format!("m_{slot:02}.bin")).expect("move init");
        w.write_chunk(&[fill; 16_384]).expect("move init chunk");
        w.finish().expect("move init finish");
      }
      writeln!(stdout, "ROUND 0").expect("stdout");
      stdout.flush().expect("flush");
      for round in 1usize..=usize::MAX {
        writeln!(stdout, "MOVING {round}").expect("stdout");
        stdout.flush().expect("flush");
        for slot in 0..12usize {
          let name = format!("m_{slot:02}.bin");
          let src_id = BlobObjectId { container: "src".to_owned(), object: name.clone() };
          let dst_id = BlobObjectId { container: "dst".to_owned(), object: name };
          backend.move_object(&src_id, &dst_id).expect("move to dst");
        }
        for slot in 0..12usize {
          let name = format!("m_{slot:02}.bin");
          let dst_id = BlobObjectId { container: "dst".to_owned(), object: name.clone() };
          let src_id = BlobObjectId { container: "src".to_owned(), object: name };
          backend.move_object(&dst_id, &src_id).expect("move to src");
        }
        writeln!(stdout, "ROUND {round}").expect("stdout");
        stdout.flush().expect("flush");
      }
    }
    "delete_container" => {
      backend.create_container("keep").expect("create keep");
      let mut kw = backend.begin_write("keep", "anchor.bin").expect("keep write");
      kw.write_chunk(&[b'K'; 4096]).expect("keep chunk");
      kw.finish().expect("keep finish");
      for round in 1usize..=usize::MAX {
        backend.create_container("ephemeral").expect("create ephemeral");
        for i in 0..64usize {
          let mut w = backend.begin_write("ephemeral", &format!("f_{i:03}.bin")).expect("eph write");
          w.write_chunk(&[b'E'; 1024]).expect("eph chunk");
          w.finish().expect("eph finish");
        }
        writeln!(stdout, "DELETING {round}").expect("stdout");
        stdout.flush().expect("flush");
        backend.delete_container("ephemeral").expect("delete ephemeral");
        writeln!(stdout, "DELETED {round}").expect("stdout");
        stdout.flush().expect("flush");
      }
    }
    other => panic!("unknown BLOB_SIGKILL_MODE_ENV: {other}"),
  }
}

#[cfg(unix)]
fn count_blob_temp_entries(root: &std::path::Path) -> Vec<std::path::PathBuf> {
  let mut found = Vec::new();
  let Ok(entries) = std::fs::read_dir(root) else {
    return found;
  };
  for entry in entries.flatten() {
    let name = entry.file_name();
    let path = entry.path();
    if name.to_str().is_some_and(|s| s.starts_with(".cordis-blob-tmp-")) {
      found.push(path);
      continue;
    }
    if path.is_dir()
      && let Ok(sub) = std::fs::read_dir(&path)
    {
      for s in sub.flatten() {
        if s.file_name().to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-")) {
          found.push(s.path());
        }
      }
    }
  }
  found
}

#[cfg(unix)]
fn verify_exact_quotas_and_post_recovery_write(root: &std::path::Path, containers: &[&str]) -> FsBlobBackend {
  let backend = FsBlobBackend::open(root).expect("reopen FsBlobBackend after SIGKILL");
  let lingering = count_blob_temp_entries(root);
  assert!(lingering.is_empty(), "open_with_quotas must sweep all orphan temp entries, found: {lingering:?}");
  let mut expected_bytes = 0u64;
  let mut expected_objects = 0usize;
  for c in containers {
    if !backend.container_exists(c).expect("container_exists") {
      continue;
    }
    for obj in backend.list_objects(c).expect("list_objects") {
      let info = backend.object_info(c, &obj).expect("object_info");
      expected_bytes += info.size;
      expected_objects += 1;
    }
  }
  assert_eq!(backend.total_bytes(), expected_bytes, "total_bytes must match surviving objects");
  assert_eq!(backend.total_objects(), expected_objects, "total_objects must match surviving objects");

  backend.create_container("post_recovery").expect("create post_recovery");
  let mut w = backend.begin_write("post_recovery", "ok.bin").expect("post_recovery write");
  w.write_chunk(b"recovered").expect("post_recovery chunk");
  w.finish().expect("post_recovery finish");
  assert_eq!(backend.total_bytes(), expected_bytes + 9);
  assert_eq!(backend.total_objects(), expected_objects + 1);
  backend
}

#[cfg(unix)]
fn read_all_blob_bytes(backend: &FsBlobBackend, container: &str, object: &str) -> Vec<u8> {
  let mut r = backend.open_read(container, object, 0, u64::MAX).expect("open_read");
  let mut out = Vec::new();
  while let Some(chunk) = r.read_chunk(16_384).expect("read_chunk") {
    out.extend_from_slice(&chunk);
  }
  out
}

#[cfg(unix)]
fn spawn_blob_sigkill_worker(mode: &str, root: &std::path::Path) -> std::process::Child {
  use std::process::{Command, Stdio};
  let exe = std::env::current_exe().expect("current_exe");
  Command::new(&exe)
    .arg("--exact")
    .arg("wasi_blobstore::wasi_blobstore_fs_sigkill_child_worker")
    .arg("--ignored")
    .arg("--nocapture")
    .env(BLOB_SIGKILL_MODE_ENV, mode)
    .env(BLOB_SIGKILL_ROOT_ENV, root)
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit())
    .spawn()
    .expect("spawn blob sigkill child")
}

#[cfg(unix)]
#[test]
fn wasi_blobstore_fs_sigkill_mid_write_and_copy_preserve_atomicity_and_sweep_orphans() {
  use std::io::{BufRead, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::time::{Duration, Instant};

  let tmp = TempDir::new("cordis-blob-sigkill-write-copy");

  // 1. SIGKILL mid-write
  let write_root = tmp.path().join("write_root");
  let mut child = spawn_blob_sigkill_worker("write", &write_root);
  let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
  let mut line = String::new();
  loop {
    line.clear();
    assert!(reader.read_line(&mut line).expect("read stdout") > 0, "write child exited prematurely");
    if line.trim() == "ROUND 1" {
      break;
    }
  }
  let data_dir = write_root.join("data");
  let deadline = Instant::now() + Duration::from_secs(10);
  let mut observed_write_tmp = false;
  while Instant::now() < deadline {
    if std::fs::read_dir(&data_dir).ok().is_some_and(|rd| rd.flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-")))) {
      observed_write_tmp = true;
      break;
    }
    std::thread::yield_now();
  }
  child.kill().expect("SIGKILL write child");
  let status = child.wait().expect("wait write child");
  assert_eq!(status.signal(), Some(9), "write child must exit via SIGKILL");
  assert!(observed_write_tmp, "expected to observe an in-flight .cordis-blob-tmp-* file before SIGKILL in write mode");

  let backend = verify_exact_quotas_and_post_recovery_write(&write_root, &["data"]);
  for slot in 0..4usize {
    let bytes = read_all_blob_bytes(&backend, "data", &format!("obj_{slot:02}.bin"));
    assert!(bytes.len() == 65_536 || bytes.len() == 262_144, "unexpected write length {}", bytes.len());
    assert!(bytes.iter().all(|&b| b == bytes[0]), "torn payload detected in write slot {slot}");
  }

  // 2. SIGKILL mid-copy
  let copy_root = tmp.path().join("copy_root");
  let mut child = spawn_blob_sigkill_worker("copy", &copy_root);
  let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
  loop {
    line.clear();
    assert!(reader.read_line(&mut line).expect("read stdout") > 0, "copy child exited prematurely");
    if line.trim() == "ROUND 1" {
      break;
    }
  }
  let dst_dir = copy_root.join("dst");
  let deadline = Instant::now() + Duration::from_secs(10);
  let mut observed_copy_tmp = false;
  while Instant::now() < deadline {
    if std::fs::read_dir(&dst_dir).ok().is_some_and(|rd| rd.flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-")))) {
      observed_copy_tmp = true;
      break;
    }
    std::thread::yield_now();
  }
  child.kill().expect("SIGKILL copy child");
  let status = child.wait().expect("wait copy child");
  assert_eq!(status.signal(), Some(9), "copy child must exit via SIGKILL");
  assert!(observed_copy_tmp, "expected to observe an in-flight .cordis-blob-tmp-* file before SIGKILL in copy mode");

  let backend = verify_exact_quotas_and_post_recovery_write(&copy_root, &["src", "dst"]);
  for slot in 0..3usize {
    let expected_fill = b'a' + slot as u8;
    let src_bytes = read_all_blob_bytes(&backend, "src", &format!("src_{slot:02}.bin"));
    assert_eq!(src_bytes.len(), 262_144);
    assert!(src_bytes.iter().all(|&b| b == expected_fill), "copy source corrupted at slot {slot}");
    let dst_bytes = read_all_blob_bytes(&backend, "dst", &format!("dst_{slot:02}.bin"));
    assert_eq!(dst_bytes.len(), 262_144);
    assert!(dst_bytes.iter().all(|&b| b == expected_fill), "copy destination torn at slot {slot}");
  }
}

#[cfg(unix)]
#[test]
fn wasi_blobstore_fs_sigkill_mid_move_and_delete_container_preserve_integrity_and_sweep_tombstones() {
  use std::io::{BufRead, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::time::{Duration, Instant};

  let tmp = TempDir::new("cordis-blob-sigkill-move-del");

  // 1. SIGKILL mid-move
  let move_root = tmp.path().join("move_root");
  let mut child = spawn_blob_sigkill_worker("move", &move_root);
  let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
  let mut line = String::new();
  let mut saw_round1 = false;
  loop {
    line.clear();
    assert!(reader.read_line(&mut line).expect("read stdout") > 0, "move child exited prematurely");
    let trimmed = line.trim();
    if trimmed == "ROUND 1" {
      saw_round1 = true;
    } else if saw_round1 && trimmed.starts_with("MOVING ") {
      break;
    }
  }
  child.kill().expect("SIGKILL move child");
  let status = child.wait().expect("wait move child");
  assert_eq!(status.signal(), Some(9), "move child must exit via SIGKILL");

  let backend = verify_exact_quotas_and_post_recovery_write(&move_root, &["src", "dst"]);
  for slot in 0..12usize {
    let name = format!("m_{slot:02}.bin");
    let in_src = backend.has_object("src", &name).expect("has src");
    let in_dst = backend.has_object("dst", &name).expect("has dst");
    assert!(in_src ^ in_dst, "moved object {name} must exist in exactly one of src or dst (in_src={in_src}, in_dst={in_dst})");
    let container = if in_src { "src" } else { "dst" };
    let bytes = read_all_blob_bytes(&backend, container, &name);
    let expected_fill = b'0' + (slot % 10) as u8;
    assert_eq!(bytes.len(), 16_384);
    assert!(bytes.iter().all(|&b| b == expected_fill), "moved object {name} payload corrupted");
  }

  // 2. SIGKILL mid-delete_container
  let del_root = tmp.path().join("del_root");
  let mut child = spawn_blob_sigkill_worker("delete_container", &del_root);
  let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
  loop {
    line.clear();
    assert!(reader.read_line(&mut line).expect("read stdout") > 0, "delete_container child exited prematurely");
    if line.trim() == "DELETED 1" {
      break;
    }
  }
  let deadline = Instant::now() + Duration::from_secs(10);
  let mut observed_tombstone = false;
  while Instant::now() < deadline {
    if std::fs::read_dir(&del_root).ok().is_some_and(|rd| rd.flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-del-")))) {
      observed_tombstone = true;
      break;
    }
    std::thread::yield_now();
  }
  child.kill().expect("SIGKILL delete_container child");
  let status = child.wait().expect("wait delete_container child");
  assert_eq!(status.signal(), Some(9), "delete_container child must exit via SIGKILL");
  assert!(observed_tombstone, "expected to observe an in-flight .cordis-blob-tmp-del-* tombstone before SIGKILL");

  let backend = verify_exact_quotas_and_post_recovery_write(&del_root, &["keep", "ephemeral"]);
  let keep_bytes = read_all_blob_bytes(&backend, "keep", "anchor.bin");
  assert_eq!(keep_bytes.len(), 4096);
  assert!(keep_bytes.iter().all(|&b| b == b'K'), "keep container corrupted after delete_container SIGKILL");
}

#[tokio::test]
async fn wasi_blobstore_streaming_write_no_lost_wakeup_and_early_drop_cleanup() {
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  struct FastBlockingWriter {
    active: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
  }
  impl Drop for FastBlockingWriter {
    fn drop(&mut self) {
      self.active.fetch_sub(1, Ordering::AcqRel);
      self.dropped.fetch_add(1, Ordering::AcqRel);
    }
  }
  impl BlobWriteStream for FastBlockingWriter {
    fn write_chunk(&mut self, _chunk: &[u8]) -> Result<(), String> {
      Ok(())
    }
    fn finish(self: Box<Self>) -> Result<(), String> {
      Ok(())
    }
  }
  struct FastBlockingBackend {
    active: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
  }
  impl BlobBackend for FastBlockingBackend {
    fn is_blocking(&self) -> bool {
      true
    }
    fn create_container(&self, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn container_exists(&self, _name: &str) -> Result<bool, String> {
      Ok(true)
    }
    fn get_container_info(&self, name: &str) -> Result<BlobContainerMetadata, String> {
      Ok(BlobContainerMetadata { name: name.to_owned(), created_at: 0 })
    }
    fn delete_container(&self, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn list_objects(&self, _container: &str) -> Result<Vec<String>, String> {
      Ok(Vec::new())
    }
    fn has_object(&self, _container: &str, _object: &str) -> Result<bool, String> {
      Ok(false)
    }
    fn object_info(&self, _container: &str, _object: &str) -> Result<BlobObjectMetadata, String> {
      Err("not found".to_owned())
    }
    fn open_read(&self, _container: &str, _object: &str, _start: u64, _end: u64) -> Result<Box<dyn BlobReadStream>, String> {
      Err("not found".to_owned())
    }
    fn begin_write(&self, _container: &str, _object: &str) -> Result<Box<dyn BlobWriteStream>, String> {
      self.active.fetch_add(1, Ordering::AcqRel);
      Ok(Box::new(FastBlockingWriter { active: Arc::clone(&self.active), dropped: Arc::clone(&self.dropped) }))
    }
    fn delete_object(&self, _container: &str, _object: &str) -> Result<(), String> {
      Ok(())
    }
    fn clear(&self, _container: &str) -> Result<(), String> {
      Ok(())
    }
  }

  let active = Arc::new(AtomicUsize::new(0));
  let dropped = Arc::new(AtomicUsize::new(0));
  let store = BlobStore::with_backend(FastBlockingBackend { active: Arc::clone(&active), dropped: Arc::clone(&dropped) });
  let loader = default_loader().with_blob_store(store).with_allowed_blob_containers(["fast"]);
  let (_ctx, _fiber, handle) = load_blob_handle(&loader, "blob-wakeup-stress", build_wasi_blobstore_component()).await.unwrap();

  let rounds = 32usize;
  tokio::time::timeout(Duration::from_secs(15), async {
    for i in 0..rounds {
      let mut stream_arg = enc_pair("fast", &format!("stream-{i}.bin"));
      stream_arg.extend_from_slice(&4u16.to_le_bytes());
      stream_arg.push(b'A');
      assert_eq!(handle.call_service("s", "put_stream_mb", stream_arg).await.unwrap(), vec![0]);

      let abort_arg = enc_put("fast", &format!("abort-{i}.bin"), &[b'B'; 512]);
      assert_eq!(handle.call_service("s", "put_abort", abort_arg).await.unwrap(), vec![0]);
    }
  })
  .await
  .expect("streaming writes and early outgoing-value drops must not deadlock on lost wakeups");

  assert_eq!(active.load(Ordering::Acquire), 0, "all streaming writers must be cleanly dropped");
  assert_eq!(dropped.load(Ordering::Acquire), rounds * 2);
}

#[test]
fn wasi_blobstore_fs_clear_concurrent_with_writes_preserves_exact_quotas() {
  use std::sync::Barrier;

  let tmp = TempDir::new("cordis-blob-clear-race");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(64 * 1024).with_max_container_bytes(4 * 1024 * 1024).with_max_total_bytes(4 * 1024 * 1024);
  let backend = Arc::new(FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("open FsBlobBackend"));
  backend.create_container("race").expect("create container");

  let writer_threads = 3usize;
  let barrier = Arc::new(Barrier::new(writer_threads + 1));
  let mut handles = Vec::new();
  let sizes = [17usize, 1024, 4096, 13_337, 257];

  for tid in 0..writer_threads {
    let b = Arc::clone(&backend);
    let bar = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for iter in 0..80usize {
        let obj = format!("slot-{}.bin", iter % 4);
        let sz = sizes[(iter + tid) % sizes.len()];
        let payload = vec![b'a' + ((iter + tid) % 26) as u8; sz];
        let mut w = b.begin_write("race", &obj).expect("begin_write");
        w.write_chunk(&payload).expect("write_chunk");
        w.finish().expect("finish");
      }
    }));
  }
  {
    let b = Arc::clone(&backend);
    let bar = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for _ in 0..60usize {
        b.clear("race").expect("clear");
      }
    }));
  }

  for h in handles {
    h.join().expect("thread panicked");
  }

  let (mut disk_bytes, mut disk_objects) = (0u64, 0usize);
  for entry in std::fs::read_dir(tmp.path().join("race")).expect("read_dir race") {
    let entry = entry.expect("dir entry");
    let fname = entry.file_name();
    if fname.to_str().is_some_and(|s| s.starts_with(".cordis-blob-tmp-")) {
      continue;
    }
    let meta = entry.metadata().expect("metadata");
    if meta.is_file() {
      disk_bytes += meta.len();
      disk_objects += 1;
    }
  }

  assert_eq!(backend.total_bytes(), disk_bytes, "total_bytes drifted from on-disk regular files after concurrent clear/write");
  assert_eq!(backend.total_objects(), disk_objects, "total_objects drifted from on-disk regular files after concurrent clear/write");

  backend.clear("race").expect("final clear");
  assert_eq!(backend.total_bytes(), 0);
  assert_eq!(backend.total_objects(), 0);
}

#[test]
fn memory_blob_delete_and_recreate_with_open_write_stream_preserves_quotas() {
  let quotas =
    BlobQuotaConfig { max_containers: 4, max_objects_per_container: 8, max_total_objects: 8, max_object_bytes: 256, max_container_bytes: 128, max_total_bytes: 256, max_in_flight_streams: 2 };
  let backend = MemoryBlobBackend::with_quotas(quotas);

  // 1. Stale stream finish after delete + recreate must fail without committing or mutating recreated container.
  backend.create_container("reused").expect("create reused");
  let mut stale = backend.begin_write("reused", "stale.txt").expect("begin stale");
  stale.write_chunk(&[b's'; 64]).expect("write stale");
  backend.delete_container("reused").expect("delete reused");
  backend.create_container("reused").expect("recreate reused");

  let mut live = backend.begin_write("reused", "fresh.txt").expect("begin live");
  live.write_chunk(b"ok").expect("write live");
  live.finish().expect("finish live");

  let chunk_err = stale.write_chunk(b"x").expect_err("stale write_chunk must fail against recreated container");
  assert!(chunk_err.contains("does not exist"), "unexpected stale write_chunk error: {chunk_err}");
  let fin_err = stale.finish().expect_err("stale finish must fail against recreated container");
  assert!(fin_err.contains("does not exist"), "unexpected stale finish error: {fin_err}");
  assert_eq!(backend.list_objects("reused").expect("list reused"), vec!["fresh.txt".to_owned()]);
  assert!(!backend.has_object("reused", "stale.txt").expect("has stale"));
  assert_eq!(backend.total_objects(), 1);
  assert_eq!(backend.total_bytes(), 2);

  // 2. Dropping a stale stream after delete + recreate must not decrement the recreated container's in_flight_bytes.
  let mut stale_drop = backend.begin_write("reused", "drop.txt").expect("begin stale_drop");
  stale_drop.write_chunk(&[b'a'; 100]).expect("write stale_drop");
  backend.delete_container("reused").expect("delete reused 2");
  backend.create_container("reused").expect("recreate reused 2");

  let mut live2 = backend.begin_write("reused", "live2.txt").expect("begin live2");
  live2.write_chunk(&[b'y'; 100]).expect("write live2");
  drop(stale_drop);

  // Remaining container quota for live2 is 28 bytes (128 - 100); exceeding 128 must fail immediately.
  let over_err = live2.write_chunk(&[b'z'; 29]).expect_err("dropping stale stream must not grant extra container quota");
  assert!(over_err.contains("byte quota"), "unexpected quota error: {over_err}");
  live2.write_chunk(&[b'z'; 28]).expect("write remaining 28 bytes up to 128");
  live2.finish().expect("finish live2");
  assert_eq!(backend.total_bytes(), 128);
  assert_eq!(backend.total_objects(), 1);

  // 3. Global in-flight stream and byte counters must be fully released (2 streams and 128 more bytes fit in 256 total).
  backend.create_container("other").expect("create other");
  let mut w1 = backend.begin_write("other", "a.bin").expect("begin w1");
  let mut w2 = backend.begin_write("other", "b.bin").expect("begin w2");
  w1.write_chunk(&[b'1'; 64]).expect("write w1");
  w2.write_chunk(&[b'2'; 64]).expect("write w2");
  w1.finish().expect("finish w1");
  w2.finish().expect("finish w2");
  assert_eq!(backend.total_bytes(), 256);
  assert_eq!(backend.total_objects(), 3);
}

#[test]
fn fs_blob_write_chunk_queries_live_target_size_after_delete_and_refill() {
  let tmp = TempDir::new("cordis-blob-fs-live-overwrite-quota");
  let quotas = BlobQuotaConfig::default().with_max_object_bytes(128).with_max_container_bytes(128).with_max_total_bytes(256);
  let backend = FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("open FsBlobBackend");
  backend.create_container("c").expect("create c");

  // Fill container to full 128-byte quota with target.bin.
  let mut init = backend.begin_write("c", "target.bin").expect("begin init");
  init.write_chunk(&[b'a'; 128]).expect("write init");
  init.finish().expect("finish init");

  // Open an overwrite stream on target.bin, then delete target.bin and refill the container with filler.bin.
  let mut overwrite = backend.begin_write("c", "target.bin").expect("begin overwrite");
  backend.delete_object("c", "target.bin").expect("delete target.bin");
  let mut filler = backend.begin_write("c", "filler.bin").expect("begin filler");
  filler.write_chunk(&[b'b'; 128]).expect("write filler");
  filler.finish().expect("finish filler");

  // write_chunk must re-stat target.bin (now absent) and reject immediately without staging bytes on disk.
  let err = overwrite.write_chunk(&[b'c'; 64]).expect_err("write_chunk must reject when overwrite target was deleted and quota refilled");
  assert!(err.contains("byte quota"), "expected container byte quota error, got: {err}");

  let mut temp_bytes = 0u64;
  for entry in std::fs::read_dir(tmp.path().join("c")).expect("read_dir c") {
    let entry = entry.expect("dir entry");
    if entry.file_name().to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-")) {
      temp_bytes += entry.metadata().expect("temp metadata").len();
    }
  }
  assert_eq!(temp_bytes, 0, "rejected write_chunk must not stage bytes on disk");

  drop(overwrite);
  assert_eq!(backend.total_bytes(), 128);
  assert_eq!(backend.total_objects(), 1);
}

#[test]
fn fs_blob_copy_object_native_quotas_self_copy_symlinks_and_concurrent_writes() {
  use cordis_package_wasm::BlobObjectId;

  let tmp = TempDir::new("cordis-blob-fs-copy-and-concurrent");
  let quotas = BlobQuotaConfig::default()
    .with_max_object_bytes(3 * 1024 * 1024)
    .with_max_container_bytes(4 * 1024 * 1024)
    .with_max_total_bytes(8 * 1024 * 1024)
    .with_max_objects_per_container(16)
    .with_max_total_objects(64);
  let backend = Arc::new(FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("open FsBlobBackend"));
  for c in ["c0", "c1", "c2", "c3", "src", "dest"] {
    backend.create_container(c).expect("create container");
  }

  // 1. Concurrent multi-container streaming writes update in-memory object sizes without mutex-held syscalls.
  std::thread::scope(|s| {
    for idx in 0..4usize {
      let b = Arc::clone(&backend);
      s.spawn(move || {
        let cname = format!("c{idx}");
        let payload = vec![b'A' + idx as u8; 192 * 1024];
        let mut w = b.begin_write(&cname, "stream.bin").expect("begin concurrent write");
        for chunk in payload.chunks(64 * 1024) {
          w.write_chunk(chunk).expect("write concurrent chunk");
        }
        w.finish().expect("finish concurrent write");
      });
    }
  });
  assert_eq!(backend.total_objects(), 4);
  assert_eq!(backend.total_bytes(), 4 * 192 * 1024);

  // 2. Multi-megabyte cross-container and intra-container native copy_object.
  let big_len = 2 * 1024 * 1024usize;
  let big_data: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
  let mut w = backend.begin_write("src", "big.bin").expect("begin big");
  for chunk in big_data.chunks(64 * 1024) {
    w.write_chunk(chunk).expect("write big chunk");
  }
  w.finish().expect("finish big");

  let src_id = BlobObjectId { container: "src".into(), object: "big.bin".into() };
  let dest_id = BlobObjectId { container: "dest".into(), object: "big-copy.bin".into() };
  let same_container_copy = BlobObjectId { container: "src".into(), object: "big-dup.bin".into() };
  backend.copy_object(&src_id, &dest_id).expect("cross-container copy");
  backend.copy_object(&src_id, &same_container_copy).expect("intra-container copy");
  assert_eq!(backend.object_info("dest", "big-copy.bin").expect("dest info").size, big_len as u64);
  assert_eq!(backend.object_info("src", "big-dup.bin").expect("dup info").size, big_len as u64);

  let mut rd = backend.open_read("dest", "big-copy.bin", 0, (big_len - 1) as u64).expect("open copied");
  let mut read_back = Vec::with_capacity(big_len);
  while let Some(chunk) = rd.read_chunk(64 * 1024).expect("read copied") {
    read_back.extend_from_slice(&chunk);
  }
  assert_eq!(read_back, big_data, "copied multi-megabyte blob must match source byte-for-byte");

  // 3. Self-copy (src == dest) succeeds without rewriting or altering quota totals; missing self-copy errors.
  let bytes_before_self = backend.total_bytes();
  let objs_before_self = backend.total_objects();
  backend.copy_object(&src_id, &src_id).expect("self-copy existing");
  assert_eq!(backend.total_bytes(), bytes_before_self);
  assert_eq!(backend.total_objects(), objs_before_self);
  let missing = BlobObjectId { container: "src".into(), object: "missing.bin".into() };
  assert!(backend.copy_object(&missing, &missing).expect_err("missing self-copy must fail").contains("does not exist"));

  // 4. Quota exhaustion during copy_object fails cleanly, leaves zero temp files, and releases in-flight counters.
  // `src` currently holds 4 MiB (max_container_bytes = 4 MiB), so copying another 2 MiB into `src` must fail.
  let over_id = BlobObjectId { container: "src".into(), object: "over.bin".into() };
  let q_err = backend.copy_object(&dest_id, &over_id).expect_err("over-quota copy must fail");
  assert!(q_err.contains("byte quota"), "expected byte quota error, got: {q_err}");
  for entry in std::fs::read_dir(tmp.path().join("src")).expect("read_dir src") {
    let name = entry.expect("entry").file_name();
    assert!(!name.to_str().is_some_and(|n| n.starts_with(".cordis-blob-tmp-")), "no temp file may remain after failed copy: {name:?}");
  }

  // 5. Symlink rejection on copy_object source and destination.
  #[cfg(unix)]
  {
    let outside = tmp.path().join("outside-secret.txt");
    std::fs::write(&outside, b"secret").expect("write outside");
    std::os::unix::fs::symlink(&outside, tmp.path().join("src").join("sym-src.bin")).expect("symlink src");
    std::os::unix::fs::symlink(&outside, tmp.path().join("dest").join("sym-dest.bin")).expect("symlink dest");
    let sym_src = BlobObjectId { container: "src".into(), object: "sym-src.bin".into() };
    let sym_dest = BlobObjectId { container: "dest".into(), object: "sym-dest.bin".into() };
    let ok_dest = BlobObjectId { container: "dest".into(), object: "ok.bin".into() };
    let s_err = backend.copy_object(&sym_src, &ok_dest).expect_err("symlink source must be rejected");
    assert!(s_err.contains("symlink"), "expected symlink error for source, got: {s_err}");
    let d_err = backend.copy_object(&src_id, &sym_dest).expect_err("symlink dest must be rejected");
    assert!(d_err.contains("symlink"), "expected symlink error for dest, got: {d_err}");
    let _ = std::fs::remove_file(tmp.path().join("src").join("sym-src.bin"));
    let _ = std::fs::remove_file(tmp.path().join("dest").join("sym-dest.bin"));
  }

  // 6. Overwrite, move_object, delete_object, and clear keep the in-memory size index exact.
  let small_id = BlobObjectId { container: "dest".into(), object: "small.bin".into() };
  let mut sw = backend.begin_write("dest", "small.bin").expect("begin small");
  sw.write_chunk(b"tiny").expect("write small");
  sw.finish().expect("finish small");
  // Overwrite 2 MiB `dest/big-copy.bin` with 4-byte `dest/small.bin` via copy_object.
  backend.copy_object(&small_id, &dest_id).expect("overwrite big with small");
  assert_eq!(backend.object_info("dest", "big-copy.bin").expect("overwritten info").size, 4);
  // Move `src/big-dup.bin` (2 MiB) -> `dest/moved.bin`, delete `src/big.bin`, clear `dest`, and verify exact totals.
  let moved_id = BlobObjectId { container: "dest".into(), object: "moved.bin".into() };
  backend.move_object(&same_container_copy, &moved_id).expect("move big-dup");
  backend.delete_object("src", "big.bin").expect("delete src/big.bin");
  backend.clear("dest").expect("clear dest");
  assert_eq!(backend.total_objects(), 4);
  assert_eq!(backend.total_bytes(), 4 * 192 * 1024);
}

#[test]
fn fs_blob_concurrent_copy_races_delete_recreate_and_clear_without_leaks_or_tombstones() {
  use cordis_package_wasm::BlobObjectId;
  let tmp = TempDir::new("fs-blob-copy-race");
  let quotas = BlobQuotaConfig {
    max_containers: 8,
    max_objects_per_container: 64,
    max_total_objects: 128,
    max_object_bytes: 2 * 1024 * 1024,
    max_container_bytes: 16 * 1024 * 1024,
    max_total_bytes: 32 * 1024 * 1024,
    max_in_flight_streams: 16,
  };
  let backend = Arc::new(FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("open FsBlobBackend"));
  backend.create_container("src").expect("create src");
  backend.create_container("target").expect("create target");

  let payload = vec![0x5Au8; 64 * 1024];
  {
    let mut w = backend.begin_write("src", "seed.bin").expect("begin seed");
    w.write_chunk(&payload).expect("write seed");
    w.finish().expect("finish seed");
  }

  let barrier = Arc::new(std::sync::Barrier::new(5));
  let enotempty_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  std::thread::scope(|s| {
    for tid in 0..3usize {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      s.spawn(move || {
        bar.wait();
        let src_id = BlobObjectId { container: "src".into(), object: "seed.bin".into() };
        for i in 0..40usize {
          let dest_id = BlobObjectId { container: "target".into(), object: format!("copy-{tid}-{i}.bin") };
          let _ = b.copy_object(&src_id, &dest_id);
        }
      });
    }
    {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      let hits = Arc::clone(&enotempty_hits);
      s.spawn(move || {
        bar.wait();
        for _ in 0..30 {
          if let Err(err) = b.delete_container("target")
            && (err.contains("Directory not empty") || err.contains("ENOTEMPTY"))
          {
            hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
          }
          let _ = b.create_container("target");
        }
      });
    }
    {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      s.spawn(move || {
        bar.wait();
        for _ in 0..40 {
          let _ = b.clear("target");
        }
      });
    }
  });

  assert_eq!(enotempty_hits.load(std::sync::atomic::Ordering::Relaxed), 0, "delete_container must never fail with ENOTEMPTY");
  for entry in std::fs::read_dir(tmp.path()).expect("read root dir") {
    let name = entry.expect("root entry").file_name();
    let s = name.to_string_lossy();
    assert!(!s.starts_with(".cordis-blob-tmp-"), "leftover root temp/tombstone entry: {s}");
  }
  if tmp.path().join("target").exists() {
    for entry in std::fs::read_dir(tmp.path().join("target")).expect("read target dir") {
      let name = entry.expect("target entry").file_name();
      let s = name.to_string_lossy();
      assert!(!s.starts_with(".cordis-blob-tmp-"), "leftover target temp entry: {s}");
    }
  }
  let reopened = FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("reopen FsBlobBackend");
  assert_eq!(backend.total_objects(), reopened.total_objects(), "total_objects must match disk after copy/delete/recreate/clear races");
  assert_eq!(backend.total_bytes(), reopened.total_bytes(), "total_bytes must match disk after copy/delete/recreate/clear races");
}

#[test]
fn fs_blob_concurrent_multi_container_writes_moves_and_quota_rollbacks() {
  use cordis_package_wasm::BlobObjectId;
  let tmp = TempDir::new("fs-blob-multi-write-move");
  let quotas = BlobQuotaConfig {
    max_containers: 8,
    max_objects_per_container: 32,
    max_total_objects: 64,
    max_object_bytes: 2 * 1024 * 1024,
    max_container_bytes: 4 * 1024 * 1024,
    max_total_bytes: 16 * 1024 * 1024,
    max_in_flight_streams: 16,
  };
  let backend = Arc::new(FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("open FsBlobBackend"));
  for c in ["w0", "w1", "w2", "w3", "m0", "m1"] {
    backend.create_container(c).expect("create container");
  }
  {
    let mut w = backend.begin_write("m0", "ping.bin").expect("begin ping");
    w.write_chunk(&[0x11u8; 4096]).expect("write ping");
    w.finish().expect("finish ping");
    let mut w = backend.begin_write("m1", "pong.bin").expect("begin pong");
    w.write_chunk(&[0x22u8; 4096]).expect("write pong");
    w.finish().expect("finish pong");
  }

  let barrier = Arc::new(std::sync::Barrier::new(6));
  std::thread::scope(|s| {
    // 4 concurrent multi-MiB writers exercising batched 1 MiB quota credits across separate containers.
    for idx in 0..4usize {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      s.spawn(move || {
        bar.wait();
        let cname = format!("w{idx}");
        let chunk = vec![b'0' + idx as u8; 64 * 1024];
        let mut w = b.begin_write(&cname, "batched.bin").expect("begin batched write");
        for _ in 0..24 {
          w.write_chunk(&chunk).expect("write 64 KiB chunk");
        }
        w.finish().expect("finish 1.5 MiB write");
      });
    }
    // 2 opposing cross-container movers exercising lexicographical io_lock ordering (deadlock-free).
    {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      s.spawn(move || {
        bar.wait();
        let a = BlobObjectId { container: "m0".into(), object: "ping.bin".into() };
        let dst = BlobObjectId { container: "m1".into(), object: "ping.bin".into() };
        for _ in 0..40 {
          b.move_object(&a, &dst).expect("move m0->m1");
          b.move_object(&dst, &a).expect("move m1->m0");
        }
      });
    }
    {
      let b = Arc::clone(&backend);
      let bar = Arc::clone(&barrier);
      s.spawn(move || {
        bar.wait();
        let a = BlobObjectId { container: "m1".into(), object: "pong.bin".into() };
        let dst = BlobObjectId { container: "m0".into(), object: "pong.bin".into() };
        for _ in 0..40 {
          b.move_object(&a, &dst).expect("move m1->m0");
          b.move_object(&dst, &a).expect("move m0->m1");
        }
      });
    }
  });

  // Trigger mid-stream quota exhaustion (> 2 MiB max_object_bytes) and verify exact rollback.
  let bytes_before = backend.total_bytes();
  let objs_before = backend.total_objects();
  {
    let mut w = backend.begin_write("w0", "too-big.bin").expect("begin too-big");
    w.write_chunk(&vec![0xAAu8; 1024 * 1024]).expect("write 1 MiB");
    let err = w.write_chunk(&vec![0xBBu8; 1536 * 1024]).expect_err("2.5 MiB must exceed max_object_bytes");
    assert!(err.contains("max_object_bytes") || err.contains("quota"), "expected quota error, got: {err}");
  }
  assert_eq!(backend.total_bytes(), bytes_before);
  assert_eq!(backend.total_objects(), objs_before);

  let reopened = FsBlobBackend::open_with_quotas(tmp.path(), quotas).expect("reopen FsBlobBackend");
  assert_eq!(backend.total_objects(), reopened.total_objects());
  assert_eq!(backend.total_bytes(), reopened.total_bytes());
  assert_eq!(backend.total_objects(), 6);
  assert_eq!(backend.total_bytes(), 4 * 24 * 64 * 1024 + 2 * 4096);
}

#[test]
fn blob_backends_read_chunk_bytes_zero_copy_and_exact_streaming() {
  let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();

  // MemoryBlobBackend zero-copy Bytes streaming
  let mem = MemoryBlobBackend::new();
  mem.create_container("c").expect("create mem container");
  {
    let mut w = mem.begin_write("c", "big.bin").expect("begin mem write");
    for chunk in payload.chunks(64 * 1024) {
      w.write_chunk(chunk).expect("write mem chunk");
    }
    w.finish().expect("finish mem write");
  }
  let mut rd = mem.open_read("c", "big.bin", 0, (payload.len() - 1) as u64).expect("open mem read");
  let mut mem_out = Vec::with_capacity(payload.len());
  while let Some(chunk) = rd.read_chunk_bytes(128 * 1024).expect("read mem bytes") {
    mem_out.extend_from_slice(&chunk);
  }
  assert_eq!(mem_out, payload);

  // FsBlobBackend Bytes streaming
  let tmp = TempDir::new("fs-blob-read-bytes");
  let fs = FsBlobBackend::open(tmp.path()).expect("open fs backend");
  fs.create_container("c").expect("create fs container");
  {
    let mut w = fs.begin_write("c", "big.bin").expect("begin fs write");
    for chunk in payload.chunks(64 * 1024) {
      w.write_chunk(chunk).expect("write fs chunk");
    }
    w.finish().expect("finish fs write");
  }
  let mut rd = fs.open_read("c", "big.bin", 0, (payload.len() - 1) as u64).expect("open fs read");
  let mut fs_out = Vec::with_capacity(payload.len());
  while let Some(chunk) = rd.read_chunk_bytes(256 * 1024).expect("read fs bytes") {
    fs_out.extend_from_slice(&chunk);
  }
  assert_eq!(fs_out, payload);
}

#[test]
fn fs_blob_batch_delete_objects_partial_errors_and_cached_handle_cleanup() {
  let tmp = TempDir::new("fs-blob-batch-del");
  let fs = FsBlobBackend::open(tmp.path()).expect("open fs backend");
  fs.create_container("b").expect("create b");
  for i in 0..8 {
    let mut w = fs.begin_write("b", &format!("obj-{i}.bin")).expect("begin write");
    w.write_chunk(&vec![i as u8; 1024]).expect("write");
    w.finish().expect("finish");
  }
  assert_eq!(fs.total_objects(), 8);
  assert_eq!(fs.total_bytes(), 8 * 1024);

  // Batch delete existing + missing + valid objects in one call.
  fs.delete_objects("b", &["obj-0.bin".into(), "missing.bin".into(), "obj-1.bin".into(), "obj-2.bin".into()]).expect("batch delete");
  assert_eq!(fs.total_objects(), 5);
  assert_eq!(fs.total_bytes(), 5 * 1024);
  assert!(!fs.has_object("b", "obj-0.bin").unwrap());
  assert!(fs.has_object("b", "obj-3.bin").unwrap());

  // Invalid object name in batch fails cleanly without corrupting quotas.
  let err = fs.delete_objects("b", &["obj-3.bin".into(), "../escape".into()]).expect_err("invalid name must fail");
  assert!(!err.is_empty());
  assert_eq!(fs.total_objects(), 4);
  assert_eq!(fs.total_bytes(), 4 * 1024);

  // Delete container drops cached CapDir handle and allows clean recreation.
  fs.delete_container("b").expect("delete b");
  assert_eq!(fs.total_objects(), 0);
  assert_eq!(fs.total_bytes(), 0);
  fs.create_container("b").expect("recreate b");
  let mut w = fs.begin_write("b", "fresh.bin").expect("write fresh");
  w.write_chunk(b"fresh").expect("chunk");
  w.finish().expect("finish fresh");
  assert_eq!(fs.total_objects(), 1);
  assert_eq!(fs.total_bytes(), 5);
}

#[tokio::test]
async fn wasi_blobstore_uncontended_write_panic_does_not_deadlock_pollable_or_finish() {
  struct PanickingWriter;
  impl cordis_package_wasm::BlobWriteStream for PanickingWriter {
    fn write_chunk(&mut self, _chunk: &[u8]) -> Result<(), String> {
      panic!("simulated backend writer panic");
    }
    fn finish(self: Box<Self>) -> Result<(), String> {
      Ok(())
    }
  }
  struct PanickingBackend;
  impl cordis_package_wasm::BlobBackend for PanickingBackend {
    fn create_container(&self, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn container_exists(&self, _name: &str) -> Result<bool, String> {
      Ok(true)
    }
    fn delete_container(&self, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn get_container_info(&self, name: &str) -> Result<cordis_package_wasm::BlobContainerMetadata, String> {
      Ok(cordis_package_wasm::BlobContainerMetadata { name: name.to_owned(), created_at: 0 })
    }
    fn has_object(&self, _container: &str, _name: &str) -> Result<bool, String> {
      Ok(false)
    }
    fn object_info(&self, container: &str, name: &str) -> Result<cordis_package_wasm::BlobObjectMetadata, String> {
      Ok(cordis_package_wasm::BlobObjectMetadata { name: name.to_owned(), container: container.to_owned(), created_at: 0, size: 0 })
    }
    fn list_objects(&self, _container: &str) -> Result<Vec<String>, String> {
      Ok(Vec::new())
    }
    fn delete_object(&self, _container: &str, _name: &str) -> Result<(), String> {
      Ok(())
    }
    fn clear(&self, _container: &str) -> Result<(), String> {
      Ok(())
    }
    fn copy_object(&self, _src: &cordis_package_wasm::BlobObjectId, _dest: &cordis_package_wasm::BlobObjectId) -> Result<(), String> {
      Ok(())
    }
    fn move_object(&self, _src: &cordis_package_wasm::BlobObjectId, _dest: &cordis_package_wasm::BlobObjectId) -> Result<(), String> {
      Ok(())
    }
    fn begin_write(&self, _container: &str, _name: &str) -> Result<Box<dyn cordis_package_wasm::BlobWriteStream>, String> {
      Ok(Box::new(PanickingWriter))
    }
    fn open_read(&self, _container: &str, _name: &str, _start: u64, _end: u64) -> Result<Box<dyn cordis_package_wasm::BlobReadStream>, String> {
      Err("unsupported".into())
    }
  }

  let store = BlobStore::with_backend(PanickingBackend);
  let loader = permissive_loader(WasmResourceLimits::default()).with_blob_store(store).with_allowed_blob_containers(["c"]);
  let wasm = build_wasi_blobstore_component();
  let ctx = Context::new();
  let (fiber, handle) = mount_loaded(&ctx, &loader, "panic-blob", wasm).await.expect("mount panic-blob");
  let res = tokio::time::timeout(std::time::Duration::from_secs(5), handle.call_service("s", "put", enc_put("c", "k", b"boom")))
    .await
    .expect("must not deadlock on writer panic")
    .expect("guest call returns encoded result");
  assert_ne!(res, vec![0], "panicking writer must surface an error, not Ok");
  let _ = fiber.dispose().await;
}

#[cfg(unix)]
#[test]
fn fs_blob_writer_finish_keeps_quota_consistent_when_sync_dir_fails() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TempDir::new("cordis-blob-sync-dir-fail");
  let quotas = BlobQuotaConfig::default().with_max_container_bytes(16).with_max_total_bytes(32).with_max_objects_per_container(2);
  let store = BlobStore::with_fs_quotas(dir.path(), quotas).expect("open fs blob store");
  store.create_container("c").expect("create container");

  let mut writer = store.begin_write("c", "obj1").expect("begin write");
  writer.write_chunk(b"0123456789ab").expect("write 12 bytes");

  // Mode 0o300 (wx without r): rename inside `c` succeeds, while sync_dir's O_RDONLY open fails with PermissionDenied.
  let c_path = dir.path().join("c");
  let orig_perms = std::fs::metadata(&c_path).expect("stat container dir").permissions();
  std::fs::set_permissions(&c_path, std::fs::Permissions::from_mode(0o300)).expect("chmod 0300");

  let finish_err = writer.finish().expect_err("sync_dir must fail on unreadable container dir");
  std::fs::set_permissions(&c_path, orig_perms).expect("restore container dir permissions");
  assert!(finish_err.contains("failed to sync blob container"), "unexpected finish error: {finish_err}");

  // Object is live on disk after rename, and FsQuotaState must have recorded its 12 bytes.
  assert!(store.has_object("c", "obj1").expect("has_object"));
  assert_eq!(store.object_info("c", "obj1").expect("object_info").size, 12);

  // Attempting to write 8 more bytes (12 + 8 = 20 > 16) must be rejected by quota enforcement.
  let mut w_over = store.begin_write("c", "obj2").expect("begin obj2");
  let over_err = w_over.write_chunk(b"12345678").expect_err("quota must account for committed obj1");
  assert!(over_err.contains("byte quota"), "unexpected quota error: {over_err}");
  drop(w_over);

  // Writing 4 bytes (12 + 4 = 16 <= 16) must still succeed.
  let mut w_fit = store.begin_write("c", "obj2").expect("begin obj2 fit");
  w_fit.write_chunk(b"1234").expect("write 4 bytes");
  w_fit.finish().expect("finish obj2 fit");
}

#[tokio::test]
async fn wasi_blobstore_consume_sync_enforces_host_heap_budget() {
  let store = BlobStore::new();
  store.create_container("alpha").expect("create alpha");
  let mut w_big = store.begin_write("alpha", "big.bin").expect("begin big");
  w_big.write_chunk(&vec![0xAA; 4096]).expect("write big");
  w_big.finish().expect("finish big");
  let mut w_small = store.begin_write("alpha", "small.bin").expect("begin small");
  w_small.write_chunk(b"tiny-payload").expect("write small");
  w_small.finish().expect("finish small");

  let limits = WasmResourceLimits { max_wasi_http_host_bytes: 2048, ..Default::default() };
  let loader = permissive_loader(limits).with_blob_store(store).with_allowed_blob_containers(["alpha"]);
  let (_ctx, fiber, handle) = load_blob_handle(&loader, "blob-sync-budget", build_wasi_blobstore_component()).await.expect("load blob component");

  let big_res = handle.call_service("s", "get_sync", enc_range("alpha", "big.bin", 0, u64::MAX)).await.expect("call get_sync big");
  assert_ne!(big_res[0], 0, "4096-byte sync read must fail when max_wasi_http_host_bytes=2048");
  let err_msg = String::from_utf8_lossy(&big_res[1..]);
  assert!(err_msg.contains("host heap budget"), "expected host heap budget error, got: {err_msg}");

  let small_res = handle.call_service("s", "get_sync", enc_range("alpha", "small.bin", 0, u64::MAX)).await.expect("call get_sync small");
  assert_eq!(small_res[0], 0, "small sync read within budget must succeed: {}", String::from_utf8_lossy(&small_res[1..]));
  assert_eq!(u64::from_le_bytes(small_res[1..9].try_into().unwrap()), 12);
  assert_eq!(&small_res[9..], b"tiny-payload");
  let _ = fiber.dispose().await;
}

#[test]
fn fs_blob_move_object_concurrent_write_never_exceeds_max_container_bytes() {
  use cordis_package_wasm::BlobObjectId;
  use std::sync::Barrier;

  let dir = TempDir::new("cordis-blob-move-quota-race");
  let quotas = BlobQuotaConfig::default().with_max_container_bytes(100).with_max_total_bytes(500).with_max_object_bytes(100);
  let backend = Arc::new(FsBlobBackend::open_with_quotas(dir.path(), quotas).expect("open fs backend"));
  backend.create_container("src").expect("create src");
  backend.create_container("dest").expect("create dest");

  for i in 0..20usize {
    backend.clear("src").expect("clear src");
    backend.clear("dest").expect("clear dest");
    let mut w = backend.begin_write("src", "obj").expect("begin src obj");
    w.write_chunk(&[b'M'; 80]).expect("write 80B src obj");
    w.finish().expect("finish src obj");

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&backend);
    let bar1 = Arc::clone(&barrier);
    let move_thread = std::thread::spawn(move || {
      bar1.wait();
      b1.move_object(&BlobObjectId { container: "src".into(), object: "obj".into() }, &BlobObjectId { container: "dest".into(), object: format!("moved-{i}") })
    });

    let b2 = Arc::clone(&backend);
    let bar2 = Arc::clone(&barrier);
    let write_thread = std::thread::spawn(move || {
      let mut writer = b2.begin_write("dest", &format!("other-{i}")).expect("begin dest write");
      bar2.wait();
      writer.write_chunk(&[b'W'; 60])?;
      writer.finish()
    });

    let move_res = move_thread.join().expect("move thread join");
    let write_res = write_thread.join().expect("write thread join");
    assert!(!(move_res.is_ok() && write_res.is_ok()), "iteration {i}: both 80B move and 60B write succeeded, exceeding max_container_bytes=100");

    let dest_objs = backend.list_objects("dest").expect("list dest");
    let dest_bytes: u64 = dest_objs.iter().map(|o| backend.object_info("dest", o).expect("stat dest obj").size).sum();
    assert!(dest_bytes <= 100, "iteration {i}: dest container exceeded max_container_bytes=100 with {dest_bytes} bytes");
  }
}
