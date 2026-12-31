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
      ))
      (alias export $io-err "error" (type $io-err-ty))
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
                (if (i32.eqz (i32.load8_u (i32.const 516))) (then (call $io-edrop (i32.load (i32.const 520)))))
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
          (block $kdone (loop $klp
            (br_if $kdone (i32.ge_u (local.get $i) (local.get $n)))
            (call $get (local.get $cp) (local.get $cl) (i32.const 512))
            (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then
              (local.set $count (i32.const 1))
              (br $kdone)
            ))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $klp)
          ))
          (i32.store8 (i32.const 2048) (local.get $i))
          (i32.store8 (i32.const 2049) (local.get $count))
          (call $ret (i32.const 2048) (i32.const 2))
        )
      )
      (core instance $impl_inst (instantiate $impl (with "env" (instance
        (export "memory" (memory $memory)) (export "realloc" (func $realloc))
        (export "in-read" (func $c-in-read)) (export "out-write" (func $c-out-write))
        (export "in-drop" (func $c-in-drop)) (export "out-drop" (func $c-out-drop)) (export "io-edrop" (func $c-io-edrop))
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
  // Name validation rejects traversal, separators, NUL, and empty names
  for bad in ["", ".", "..", "a..b", "a/b", "a\\b", "a\0b"] {
    assert!(validate_blob_name("object", bad).is_err(), "expected {bad:?} to be rejected");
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
    assert!(!store.has_object("q", "big").unwrap());

    // Two 48-byte objects fit in 96-byte container quota
    assert_eq!(handle.call_service("s", "put", enc_put("q", "o1", &[b'a'; 48])).await.unwrap(), vec![0]);
    assert_eq!(handle.call_service("s", "put", enc_put("q", "o2", &[b'b'; 48])).await.unwrap(), vec![0]);

    // Third object exceeds max_objects_per_container (2)
    let third = handle.call_service("s", "put", enc_put("q", "o3", b"c")).await.unwrap();
    assert_eq!(third[0], 1, "{label}: 3rd object should exceed max_objects_per_container");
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
