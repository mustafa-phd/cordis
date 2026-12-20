import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Include from '@cordisjs/include'
import Server from '@cordisjs/server'
import { Spec } from '@cordisjs/spec'
import Routes from './routes.mjs'

const exampleDir = dirname(fileURLToPath(import.meta.url))

async function verifyDirectBoot() {
  const ctx = new Context()
  try {
    await ctx.use(Server, {
      host: '127.0.0.1',
      port: 0,
    })
    await ctx.use(Routes)

    const baseUrl = ctx.std.server.publicUrl
    assert.ok(ctx.std.server.port > 0, 'server should bind to an ephemeral port')

    const healthRes = await fetch(`${baseUrl}/health`)
    assert.equal(healthRes.status, 200)
    const healthBody = await healthRes.json()
    assert.deepEqual(healthBody, {
      ok: true,
      service: 'cordis-http-api',
    })

    const helloRes = await fetch(`${baseUrl}/hello/cordis`)
    assert.equal(helloRes.status, 200)
    const helloBody = await helloRes.json()
    assert.deepEqual(helloBody, {
      message: 'Hello, cordis!',
    })
  } finally {
    await ctx.fiber.dispose()
  }
}

async function verifyDeclarativeConfig() {
  const tempDir = mkdtempSync(join(tmpdir(), 'cordis-http-api-smoke-'))
  const ctx = new Context()
  try {
    const rawConfig = readFileSync(join(exampleDir, 'cordis.yml'), 'utf8')
    const ephemeralConfig = rawConfig
      .replace('port: 3000', 'port: 0')
      .replace('./routes.mjs', resolve(exampleDir, 'routes.mjs'))
    const configPath = join(tempDir, 'cordis.yml')
    writeFileSync(configPath, ephemeralConfig, 'utf8')

    await ctx.use(Fs)
    await ctx.use(NodeFs)
    const fiber = await ctx.use(Include, { path: configPath })
    await fiber.ctx[Spec.hostKey].settle()

    const server = ctx.get('std:server')
    assert.ok(server, 'cordis.yml should register std:server')
    assert.ok(server.port > 0, 'declarative server should bind to an ephemeral port')

    const res = await fetch(`${server.publicUrl}/health`)
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.deepEqual(body, {
      ok: true,
      service: 'cordis-http-api',
    })
  } finally {
    await ctx.fiber.dispose()
    rmSync(tempDir, { recursive: true, force: true })
  }
}

await verifyDirectBoot()
await verifyDeclarativeConfig()
process.stdout.write('examples/http-api smoke test passed\n')
