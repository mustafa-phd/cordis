import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pluginDir = dirname(fileURLToPath(import.meta.url))
const entryPath = join(pluginDir, 'pkg', 'cordis_example_wasm_plugin.js')

if (!existsSync(entryPath)) {
  const build = spawnSync(process.execPath, [join(pluginDir, 'build.mjs')], {
    cwd: pluginDir,
    stdio: 'inherit',
  })
  if (build.error) throw build.error
  if (build.status !== 0) process.exit(build.status ?? 1)
}

const require = createRequire(import.meta.url)
const wasm = require(entryPath)

// 1. Verify direct serde-wasm-bindgen round-trip (no JSON strings).
const directResult = wasm.handle_request_wasm({
  name: 'Cordis',
  count: 41,
})
assert.deepEqual(directResult, {
  greeting: 'Hello, Cordis!',
  count: 42,
  plugin: 'cordis-example-wasm-plugin',
})

// 2. Verify binary postcard wire round-trip (Uint8Array in -> Uint8Array out).
const requestBytes = wasm.encode_request_bytes_wasm({
  name: 'postcard',
  count: 9,
})
assert.ok(requestBytes instanceof Uint8Array, 'encoded postcard request should be a Uint8Array')
assert.ok(requestBytes.byteLength > 0, 'encoded postcard request should be non-empty')

const responseBytes = wasm.handle_request_bytes_wasm(requestBytes)
assert.ok(responseBytes instanceof Uint8Array, 'postcard response should be a Uint8Array')
assert.ok(responseBytes.byteLength > 0, 'postcard response should be non-empty')

const decoded = wasm.decode_response_bytes_wasm(responseBytes)
assert.deepEqual(decoded, {
  greeting: 'Hello, postcard!',
  count: 10,
  plugin: 'cordis-example-wasm-plugin',
})

// 3. Verify malformed binary postcard payload rejects with a JS TypeError.
assert.throws(() => {
  wasm.handle_request_bytes_wasm(new Uint8Array([]))
}, TypeError)

process.stdout.write('examples/wasm-plugin smoke test passed\n')
