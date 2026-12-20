import { Context, Fiber, FiberState } from 'cordis'
import Fs, { FsError } from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Env, { EnvValidationError, isEnvWasmLoaded, requireEnvWasm } from '../src/index.ts'

const mode = process.env.NODE_ENV ?? 'development'

describe('env', () => {
  const fibers: Fiber[] = []
  const keys = new Set<string>()

  afterEach(async () => {
    for (const fiber of fibers.splice(0)) await fiber.dispose()
    for (const key of keys) delete process.env[key]
    keys.clear()
  })

  // settles a fiber, which is disposed after the test
  async function settle(fiber: Fiber) {
    fibers.push(fiber)
    await fiber
  }

  async function setup(files: MemoryFs.Tree, Provider = MemoryFs) {
    const root = new Context()
    await settle(root.use(Fs, { baseUrl: 'mem:///' }))
    await settle(root.use(Provider, { mount: 'mem:', files }))
    return root
  }

  // sets a variable of the process environment for the current test
  function stub(key: string, value: string) {
    keys.add(key)
    process.env[key] = value
  }

  it('loads the files in priority order', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\nCORDIS_ENV_B=env\nCORDIS_ENV_C=env\n',
      '.env.local': 'CORDIS_ENV_B=local\nCORDIS_ENV_C=local\n',
      [`.env.${mode}.local`]: 'CORDIS_ENV_C=mode-local\n',
    })
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')).to.include({
      CORDIS_ENV_A: 'env',
      CORDIS_ENV_B: 'local',
      CORDIS_ENV_C: 'mode-local',
    })
  })

  it('takes a variable of the process environment over the files', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n',
    })
    stub('CORDIS_ENV_A', 'process')
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')).to.include({ CORDIS_ENV_A: 'process', CORDIS_ENV_B: 'env' })
  })

  it('takes a variable of the process environment of an empty value over the files', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n',
    })
    stub('CORDIS_ENV_A', '')
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')).to.include({ CORDIS_ENV_A: '', CORDIS_ENV_B: 'env' })
  })

  it('does not modify the process environment', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n',
    })
    stub('CORDIS_ENV_B', 'process')
    const before = { ...process.env }
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')?.CORDIS_ENV_A).to.equal('env')
    expect(process.env).to.deep.equal(before)
  })

  it('expands a reference to a variable declared before', async () => {
    const ctx = await setup({
      // the referenced variable sorts after the one that references it
      // oxlint-disable-next-line no-template-curly-in-string
      '.env': 'CORDIS_ENV_Z_HOST=localhost\nCORDIS_ENV_A_URL=http://${CORDIS_ENV_Z_HOST}/\n',
    })
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')?.CORDIS_ENV_A_URL).to.equal('http://localhost/')
  })

  it('expands a reference to a variable of the process environment', async () => {
    const ctx = await setup({
      // oxlint-disable-next-line no-template-curly-in-string
      '.env': 'CORDIS_ENV_URL=http://${CORDIS_ENV_HOST}/\n',
    })
    stub('CORDIS_ENV_HOST', 'localhost')
    await settle(ctx.use(Env))
    expect(ctx.get('std:env')?.CORDIS_ENV_URL).to.equal('http://localhost/')
  })

  it('reads the files again on a restart', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=old\nCORDIS_ENV_B=old\n',
    })
    const fiber = ctx.use(Env)
    await fiber
    fibers.push(fiber)
    await ctx.std.fs.file('.env').write('CORDIS_ENV_A=new\n')
    fiber.restart()
    await fiber
    expect(ctx.get('std:env')?.CORDIS_ENV_A).to.equal('new')
    expect(ctx.get('std:env')).not.to.have.property('CORDIS_ENV_B')
  })

  it('resolves the files against `ctx.std.fs.baseUrl`', async () => {
    const ctx = await setup({
      'mem://other/.env': 'CORDIS_ENV_A=other\n',
    })
    const scoped = ctx.intercept('std:fs', { baseUrl: 'mem://other/' })
    await settle(scoped.use(Env))
    expect(ctx.get('std:env')?.CORDIS_ENV_A).to.equal('other')
  })

  it('provides `ctx.std.env` once the files are loaded', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\n',
    })
    let value: string | undefined
    const consumer = ctx.inject(['std:env'], (ctx) => {
      value = ctx.std.env.CORDIS_ENV_A
    })
    fibers.push(consumer)
    await settle(ctx.use(Env))
    await consumer
    expect(value).to.equal('env')
  })

  it('provides a read-only `ctx.std.env`', async () => {
    const ctx = await setup({
      '.env': 'CORDIS_ENV_A=env\n',
    })
    await settle(ctx.use(Env))
    expect(Object.isFrozen(ctx.get('std:env'))).to.equal(true)
  })

  describe('populate', () => {
    it('assigns the variables of the files while the component is active', async () => {
      const ctx = await setup({
        '.env': 'CORDIS_ENV_A=env\nCORDIS_ENV_B=env\n',
      })
      keys.add('CORDIS_ENV_A')
      stub('CORDIS_ENV_B', 'process')
      const fiber = ctx.use(Env, { populate: true })
      await fiber
      fibers.push(fiber)
      expect(process.env.CORDIS_ENV_A).to.equal('env')
      expect(process.env.CORDIS_ENV_B).to.equal('process')
      await fiber.dispose()
      expect(process.env).not.to.have.property('CORDIS_ENV_A')
      expect(process.env.CORDIS_ENV_B).to.equal('process')
    })

    it('keeps a variable changed by others after the assignment', async () => {
      const ctx = await setup({
        '.env': 'CORDIS_ENV_A=env\n',
      })
      keys.add('CORDIS_ENV_A')
      const fiber = ctx.use(Env, { populate: true })
      await fiber
      fibers.push(fiber)
      process.env.CORDIS_ENV_A = 'other'
      await fiber.dispose()
      expect(process.env.CORDIS_ENV_A).to.equal('other')
    })
  })

  it('fails on an error other than a missing file', async () => {
    class DeniedFs extends MemoryFs {
      async read(url: URL) {
        if (url.href !== 'mem:///.env.local') return super.read(url)
        throw new FsError('PermissionDenied', url, `cannot read ${url.href}`)
      }
    }
    const ctx = await setup({}, DeniedFs)
    const fiber = ctx.use(Env)
    fibers.push(fiber)
    await fiber.then(undefined, () => {})
    expect(fiber.state).to.equal(FiberState.FAILED)
    expect(ctx.get('std:env')).toBeUndefined()
  })

  it('delegates parsing, cascade loading, and validation to cordis-env WASM over postcard', async () => {
    expect(isEnvWasmLoaded()).toBe(true)
    const wasm = requireEnvWasm()
    expect(wasm.env_version()).toBe('0.1.0')
    const spy = vi.spyOn(wasm, 'load_env_bytes')
    try {
      const ctx = await setup({
        '.env': 'CORDIS_ENV_WASM=ok\n',
      })
      await settle(ctx.use(Env))
      expect(ctx.get('std:env')?.CORDIS_ENV_WASM).toBe('ok')
      expect(spy).toHaveBeenCalledTimes(1)
    } finally {
      spy.mockRestore()
    }
  })

  it('supports mode, envDir, and explicit envFilePath overrides', async () => {
    const ctx = await setup({
      'deploy/.env': 'CORDIS_A=base\nCORDIS_B=base\n',
      'deploy/.env.staging': 'CORDIS_B=staging\n',
      'custom.env': 'CORDIS_CUSTOM=yes\n',
    })
    await settle(ctx.use(Env, { mode: 'staging', envDir: './deploy' }))
    expect(ctx.get('std:env')).to.include({
      CORDIS_A: 'base',
      CORDIS_B: 'staging',
    })

    const ctx2 = await setup({
      '.env': 'CORDIS_IGNORED=1\n',
      'custom.env': 'CORDIS_CUSTOM=yes\n',
    })
    await settle(ctx2.use(Env, { envFilePath: './custom.env' }))
    expect(ctx2.get('std:env')?.CORDIS_CUSTOM).toBe('yes')
    expect(ctx2.get('std:env')).not.to.have.property('CORDIS_IGNORED')
  })

  it('validates schema, applies defaults, and exposes frozen typed values on ctx.std.env', async () => {
    const ctx = await setup({
      '.env': 'PORT=8080\nRATIO=0.5\nDEBUG=true\nLOG_LEVEL=warn\n',
    })
    await settle(
      ctx.use(Env, {
        schema: {
          PORT: { type: 'int', required: true },
          RATIO: { type: 'float', required: true },
          DEBUG: { type: 'bool' },
          LOG_LEVEL: { type: 'string', required: true, enum: ['error', 'warn', 'info'] },
          HOST: { type: 'string', required: true, default: '127.0.0.1' },
        },
      }),
    )
    const env = ctx.get('std:env')!
    expect(Object.isFrozen(env)).toBe(true)
    expect(env.PORT).toBe(8080)
    expect(env.RATIO).toBe(0.5)
    expect(env.DEBUG).toBe(true)
    expect(env.LOG_LEVEL).toBe('warn')
    expect(env.HOST).toBe('127.0.0.1')
  })

  it('aborts with a single aggregated error and redacts secret values', async () => {
    const ctx = await setup({
      '.env': 'PORT=not-int\nAPI_SECRET=top-secret-123\nCUSTOM_KEY=hidden-val\n',
    })
    const fiber = ctx.use(Env, {
      schema: {
        DATABASE_URL: { type: 'string', required: true },
        PORT: { type: 'int', required: true },
        API_SECRET: { type: 'int', required: true },
        CUSTOM_KEY: { type: 'bool', required: true, secret: true },
      },
    })
    fibers.push(fiber)
    let caught: unknown
    await fiber.then(undefined, (err) => {
      caught = err
    })
    expect(fiber.state).toBe(FiberState.FAILED)
    expect(caught).toBeInstanceOf(EnvValidationError)
    const err = caught as EnvValidationError
    expect(err.issues).toHaveLength(4)
    expect(err.message).toContain('DATABASE_URL (env.DATABASE_URL)')
    expect(err.message).toContain('PORT (env.PORT)')
    expect(err.message).toContain('API_SECRET (env.API_SECRET)')
    expect(err.message).toContain('CUSTOM_KEY (env.CUSTOM_KEY)')
    expect(err.message).not.toContain('top-secret-123')
    expect(err.message).not.toContain('hidden-val')
    expect(err.message).toContain('[REDACTED]')
  })
})
