import { execFile, spawn } from 'node:child_process'
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { createServer, ServerResponse } from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as tar from 'tar'
import { expect, it, onTestFinished } from 'vitest'
import pkg from '../package.json' with { type: 'json' }
import { isValidYarnVersion, parsePinnedYarnVersion } from '../src/index.ts'

const testDir = dirname(fileURLToPath(import.meta.url))
const bin = resolve(testDir, '../src/bin.ts')
const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href

// The scaffold reports failures with `process.exit`, so it is exercised the way
// a user runs it: in its own directory, as a child process, against a registry.

/** Environment for the child, with the given keys replaced rather than merged. */
function childEnv(overrides: Record<string, string>) {
  const replaced = Object.keys(overrides).map((key) => key.toLowerCase())
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue
    if (replaced.includes(key.toLowerCase())) continue
    env[key] = value
  }
  return { ...env, ...overrides }
}

async function runCli(
  registry: string,
  args: string[] = [],
  options: { timeout?: number; yarn?: boolean } = {},
) {
  const cwd = await mkdtemp(join(tmpdir(), 'cordis-create-'))
  try {
    await writeFile(join(cwd, '.npmrc'), `registry=${registry}\n`)
    // `bin.ts` passes no deadline, so a test that needs one runs its own entry
    let entry = bin
    if (options.timeout || options.yarn) {
      entry = join(cwd, 'entry.mjs')
      await writeFile(
        entry,
        [
          // Keep Yarn's cache and extraction directory inside the test directory.
          `import os from 'node:os'`,
          `os.homedir = os.tmpdir = () => process.cwd()`,
          `const { default: scaffold } = await import(${JSON.stringify(pathToFileURL(resolve(testDir, '../src/index.ts')).href)})`,
          // Detect the registry with npm, then exercise Yarn staging without
          // depending on a global Yarn installation on the test machine.
          ...(options.yarn
            ? [
                `const fetcher = globalThis.fetch`,
                `globalThis.fetch = (...args) => { process.env.npm_config_user_agent = 'yarn/1.22.19'; return fetcher(...args) }`,
              ]
            : []),
          `scaffold({ name: 'cordis', version: '0.0.0', template: '@cordisjs/boilerplate', timeout: ${options.timeout} })`,
        ].join('\n'),
      )
    }
    // `get-registry` picks its lookup from `npm_config_user_agent`. Pin it to npm
    // so the registry is read from the config above and not from whichever
    // package manager happens to be running the tests.
    const env = childEnv({
      npm_config_registry: registry,
      npm_config_user_agent: 'npm/10.0.0 node/v22.0.0',
      // env-paths uses these instead of homedir on Linux and Windows.
      ...(options.yarn
        ? {
            XDG_CACHE_HOME: join(cwd, 'cache'),
            APPDATA: join(cwd, 'appdata'),
            LOCALAPPDATA: join(cwd, 'localappdata'),
          }
        : {}),
    })

    const { stdout, stderr, code } = await new Promise<{
      stdout: string
      stderr: string
      code: number
    }>((resolve) => {
      execFile(
        process.execPath,
        ['--import', tsx, entry, 'myapp', '--yes', ...args],
        {
          cwd,
          env,
        },
        (error, stdout, stderr) => {
          const code = (error as any)?.code
          resolve({ stdout, stderr, code: typeof code === 'number' ? code : 0 })
        },
      )
    })
    let packageJson: any
    try {
      packageJson = JSON.parse(await readFile(join(cwd, 'myapp', 'package.json'), 'utf8'))
    } catch {}
    const yarnRc = await readFile(join(cwd, 'myapp', '.yarnrc.yml'), 'utf8').catch(() => null)
    const hasGit = await stat(join(cwd, 'myapp', '.git')).then(
      (s) => s.isDirectory(),
      () => false,
    )
    return { output: `${stdout}${stderr}`, code, packageJson, yarnRc, hasGit }
  } finally {
    await rm(cwd, { recursive: true, force: true })
  }
}

async function runRawCli<T = undefined>(
  args: string[],
  options: {
    registry?: string
    stdin?: string | null
    userAgent?: string
    projectDir?: string
    setup?: (cwd: string) => Promise<void>
    inspect?: (cwd: string) => Promise<T>
  } = {},
) {
  const cwd = await mkdtemp(join(tmpdir(), 'cordis-create-raw-'))
  try {
    if (options.registry) {
      await writeFile(join(cwd, '.npmrc'), `registry=${options.registry}\n`)
    }
    if (options.setup) {
      await options.setup(cwd)
    }
    const env = childEnv({
      ...(options.registry ? { npm_config_registry: options.registry } : {}),
      npm_config_user_agent: options.userAgent ?? 'npm/10.0.0 node/v22.0.0',
    })
    const { stdout, stderr, code } = await new Promise<{
      stdout: string
      stderr: string
      code: number
    }>((resolve) => {
      const child = spawn(process.execPath, ['--import', tsx, bin, ...args], {
        cwd,
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (chunk) => {
        stdout += chunk
      })
      child.stderr.on('data', (chunk) => {
        stderr += chunk
      })
      child.on('close', (exitCode) => {
        resolve({ stdout, stderr, code: exitCode ?? 0 })
      })
      if (options.stdin === null) {
        child.stdin.end()
      } else if (options.stdin !== undefined) {
        child.stdin.end(options.stdin)
      }
    })
    const entries = (await readdir(cwd)).filter((name) => name !== '.npmrc')
    let packageJson: any
    try {
      packageJson = JSON.parse(
        await readFile(join(cwd, options.projectDir ?? 'myapp', 'package.json'), 'utf8'),
      )
    } catch {}
    const inspected = options.inspect ? await options.inspect(cwd) : (undefined as T)
    return { output: `${stdout}${stderr}`, code, entries, packageJson, inspected }
  } finally {
    await rm(cwd, { recursive: true, force: true })
  }
}

// Each test overrides only the response relevant to its scenario.
async function startRegistry(routes: Record<string, (res: ServerResponse) => void> = {}) {
  const server = createServer((req, res) => {
    const handler = routes[req.url!]
    if (handler) {
      handler(res)
    } else if (req.url === '/@cordisjs/boilerplate') {
      res.end(
        JSON.stringify({
          'dist-tags': { latest: '1.0.0' },
          versions: { '1.0.0': { dist: { tarball: `${url}/pkg.tgz` } } },
        }),
      )
    } else if (req.url === '/@yarnpkg/cli-dist') {
      res.end(JSON.stringify({ 'dist-tags': { latest: '9.9.9' } }))
    } else {
      res.writeHead(404)
      res.end('not found')
    }
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  onTestFinished(async () => {
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })
  return url
}

async function archive(files: Record<string, string>) {
  const source = await mkdtemp(join(tmpdir(), 'cordis-template-'))
  try {
    for (const [name, content] of Object.entries(files)) {
      const filename = join(source, 'package', name)
      await mkdir(dirname(filename), { recursive: true })
      await writeFile(filename, content)
    }
    const chunks: Buffer[] = []
    await new Promise<void>((resolve, reject) => {
      tar
        .c({ gzip: true, cwd: source }, ['package'])
        .on('data', (chunk: Buffer) => chunks.push(chunk))
        .on('end', resolve)
        .on('error', reject)
    })
    return Buffer.concat(chunks)
  } finally {
    await rm(source, { recursive: true, force: true })
  }
}

it('scaffolds the default template to completion', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, packageJson } = await runCli(registry)
  expect(code).toBe(0)
  expect(output).toContain('Done.')
  expect(packageJson.name).toBe('myapp')
}, 30000)

it('reports a registry without a scheme', async () => {
  const { output, code } = await runCli('localhost:4873')
  expect(code).toBe(1)
  expect(output).toContain('error invalid npm registry localhost:4873')
}, 30000)

it('reports an unknown dist-tag', async () => {
  const registry = await startRegistry()
  const { output, code } = await runCli(registry, ['--ref', 'nonexistent-tag-xyz'])
  expect(code).toBe(1)
  expect(output).toContain('error no tarball for nonexistent-tag-xyz')
}, 30000)

it('reports a failed tarball request with its url', async () => {
  const registry = await startRegistry()
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain(
    `error request failed with status code 404 Not Found from ${registry}/pkg.tgz`,
  )
}, 30000)

it('reports a template without package.json', async () => {
  const tarball = await archive({ 'README.md': '# template' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain('error invalid package.json from @cordisjs/boilerplate')
}, 30000)

it('reports invalid registry json', async () => {
  const registry = await startRegistry({ '/@cordisjs/boilerplate': (res) => res.end('not json') })
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain(`error invalid registry response from ${registry}/@cordisjs/boilerplate`)
}, 30000)

it('reports an invalid tarball', async () => {
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end('not a tarball') })
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain(`error invalid tarball from ${registry}/pkg.tgz`)
}, 30000)

// A 204 response has no body: stream creation throws before any error listener runs.
it('reports a tarball response without a body', async () => {
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.writeHead(204).end() })
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain(`error invalid tarball from ${registry}/pkg.tgz`)
}, 30000)

it('reports a registry that never sends headers', async () => {
  const registry = await startRegistry({ '/@cordisjs/boilerplate': () => {} })
  const { output, code } = await runCli(registry, [], { timeout: 1000 })
  expect(code).toBe(1)
  expect(output).toContain(`error timed out waiting for ${registry}/@cordisjs/boilerplate`)
}, 30000)

// Reading the body can fail after fetch has resolved; that is not invalid JSON.
it('reports a registry body timeout as a download failure', async () => {
  const registry = await startRegistry({ '/@cordisjs/boilerplate': (res) => res.write('{') })
  const { output, code } = await runCli(registry, [], { timeout: 1000 })
  expect(code).toBe(1)
  expect(output).toContain(`error timed out downloading ${registry}/@cordisjs/boilerplate`)
}, 30000)

// pipe() does not forward source errors to the tar extractor.
it('reports a tarball body timeout', async () => {
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.write(Buffer.alloc(2000)) })
  const { output, code } = await runCli(registry, [], { timeout: 1000 })
  expect(code).toBe(1)
  expect(output).toContain(`error timed out downloading ${registry}/pkg.tgz`)
}, 30000)

it('distinguishes a dropped download from an invalid archive', async () => {
  const registry = await startRegistry({
    '/pkg.tgz': (res) => {
      res.write(Buffer.alloc(2000))
      setTimeout(() => res.destroy(), 100)
    },
  })
  const { output, code } = await runCli(registry)
  expect(code).toBe(1)
  expect(output).toContain(`error unable to download ${registry}/pkg.tgz`)
}, 30000)

it('fails when automatic yarn setup cannot download its release', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, yarnRc } = await runCli(registry, [], { yarn: true })
  expect(code).toBe(1)
  expect(output).toContain('error unable to set up yarn: request failed with status code 404')
  expect(output).not.toContain('Done.')
  expect(yarnRc).toBe(null)
}, 30000)

it('reports a pinned yarn download timeout without changing the rc', async () => {
  const rc = 'yarnPath: .yarn/releases/yarn-9.9.9.cjs\n'
  const tarball = await archive({ 'package.json': '{}', '.yarnrc.yml': rc })
  const registry = await startRegistry({
    '/pkg.tgz': (res) => res.end(tarball),
    '/@yarnpkg/cli-dist/-/cli-dist-9.9.9.tgz': (res) => res.write(Buffer.alloc(2000)),
  })
  const { output, code, yarnRc } = await runCli(registry, [], { yarn: true, timeout: 1000 })
  expect(code).toBe(1)
  expect(output).toContain('error unable to set up yarn: timed out')
  expect(output).not.toContain('Done.')
  expect(yarnRc).toBe(rc)
}, 30000)

it('prints usage with --help and -h without creating directories', async () => {
  for (const flag of ['--help', '-h']) {
    const { output, code, entries } = await runRawCli([flag])
    expect(code).toBe(0)
    expect(output).toContain('Usage: create-cordis [options] [project-name]')
    for (const option of [
      '--forced',
      '--git',
      '--help',
      '--mirror',
      '--package-manager',
      '--pm',
      '--prod',
      '--ref',
      '--skip-install',
      '--template',
      '--version',
      '--yes',
    ]) {
      expect(output).toContain(option)
    }
    expect(entries).toEqual([])
  }
}, 30000)

it('prints version with --version and -v without creating directories', async () => {
  for (const flag of ['--version', '-v']) {
    const { output, code, entries } = await runRawCli([flag])
    expect(code).toBe(0)
    expect(output.trim()).toBe(pkg.version)
    expect(entries).toEqual([])
  }
}, 30000)

it('does not let boolean flags consume the positional project name', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, packageJson } = await runRawCli(['-y', 'myapp'], { registry })
  expect(code).toBe(0)
  expect(output).toContain('Done.')
  expect(packageJson.name).toBe('myapp')
}, 30000)

it('uses --mirror and -m instead of the configured npm registry', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const mirror = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  for (const flag of ['--mirror', '-m']) {
    const { output, code, packageJson } = await runCli('http://127.0.0.1:1', [flag, mirror])
    expect(code).toBe(0)
    expect(output).toContain(`Registry server: ${mirror}`)
    expect(packageJson.name).toBe('myapp')
  }
}, 30000)

it('passes --mirror into yarn staging', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const mirror = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code } = await runCli('http://127.0.0.1:1', ['--mirror', mirror], { yarn: true })
  expect(code).toBe(1)
  expect(output).toContain(`from ${mirror}/@yarnpkg/cli-dist/-/cli-dist-9.9.9.tgz`)
}, 30000)

it('rejects --mirror without a scheme', async () => {
  const registry = await startRegistry()
  const { output, code } = await runCli(registry, ['--mirror', 'localhost:4873'])
  expect(code).toBe(1)
  expect(output).toContain('error invalid npm registry localhost:4873')
}, 30000)

it('rejects an empty --mirror instead of falling back to getRegistry', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code } = await runCli(registry, ['--mirror'])
  expect(code).toBe(1)
  expect(output).toContain('error invalid npm registry')
  expect(output).not.toContain('Done.')
}, 30000)

it('exits cleanly without creating directories when the project name prompt is canceled', async () => {
  const { output, code, entries } = await runRawCli([], { stdin: null })
  expect(code).toBe(0)
  expect(output).not.toContain('TypeError')
  expect(entries).toEqual([])
}, 30000)

it('labels the git initialization step when --git is enabled', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, hasGit } = await runCli(registry, ['--git'])
  expect(code).toBe(0)
  expect(hasGit).toBe(true)
  const firstDone = output.indexOf('Done.')
  const gitHeader = output.indexOf('Initializing git repository ...')
  const secondDone = output.indexOf('Done.', gitHeader)
  expect(firstDone).toBeGreaterThan(-1)
  expect(gitHeader).toBeGreaterThan(firstDone)
  expect(secondDone).toBeGreaterThan(gitHeader)
}, 30000)

it('defaults project name to cordis-app and prints next steps under --yes without a positional arg', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, entries, packageJson } = await runRawCli(['--yes'], {
    registry,
    projectDir: 'cordis-app',
  })
  expect(code).toBe(0)
  expect(entries).toContain('cordis-app')
  expect(packageJson.name).toBe('cordis-app')
  expect(output).toContain('You can start it later by:')
  expect(output).toContain('cd cordis-app')
  expect(output).toContain('npm install')
  expect(output).toContain('npm run start')
}, 30000)

it('refuses to overwrite a non-empty directory under --yes without --forced', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, inspected } = await runRawCli(['myapp', '--yes'], {
    registry,
    async setup(cwd) {
      await mkdir(join(cwd, 'myapp'), { recursive: true })
      await writeFile(join(cwd, 'myapp', 'keep.txt'), 'precious')
    },
    async inspect(cwd) {
      return readFile(join(cwd, 'myapp', 'keep.txt'), 'utf8')
    },
  })
  expect(code).toBe(1)
  expect(output).toContain('is not empty')
  expect(output).toContain('--forced')
  expect(inspected).toBe('precious')
}, 30000)

it('refuses to overwrite an existing file under --yes without --forced', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, inspected } = await runRawCli(['myapp', '--yes'], {
    registry,
    async setup(cwd) {
      await writeFile(join(cwd, 'myapp'), 'existing-file')
    },
    async inspect(cwd) {
      return readFile(join(cwd, 'myapp'), 'utf8')
    },
  })
  expect(code).toBe(1)
  expect(output).toContain('is not a directory')
  expect(output).toContain('--forced')
  expect(inspected).toBe('existing-file')
}, 30000)

it('preserves .git while clearing other files when overwriting with --forced', async () => {
  const tarball = await archive({
    'package.json': '{"name":"template"}',
    'index.js': 'console.log(1)\n',
  })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { code, packageJson, inspected } = await runRawCli(['myapp', '--yes', '--forced'], {
    registry,
    async setup(cwd) {
      await mkdir(join(cwd, 'myapp', '.git'), { recursive: true })
      await writeFile(join(cwd, 'myapp', '.git', 'HEAD'), 'ref: refs/heads/main\n')
      await writeFile(join(cwd, 'myapp', 'stale.txt'), 'remove me')
    },
    async inspect(cwd) {
      const files = await readdir(join(cwd, 'myapp'))
      const head = await readFile(join(cwd, 'myapp', '.git', 'HEAD'), 'utf8')
      return { files, head }
    },
  })
  expect(code).toBe(0)
  expect(packageJson.name).toBe('myapp')
  expect(inspected.head).toBe('ref: refs/heads/main\n')
  expect(inspected.files).toContain('.git')
  expect(inspected.files).toContain('index.js')
  expect(inspected.files).not.toContain('stale.txt')
}, 30000)

it('allows scaffolding under --yes when target directory only contains .git', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { code, packageJson, inspected } = await runRawCli(['myapp', '--yes'], {
    registry,
    async setup(cwd) {
      await mkdir(join(cwd, 'myapp', '.git'), { recursive: true })
      await writeFile(join(cwd, 'myapp', '.git', 'HEAD'), 'ref: refs/heads/main\n')
    },
    async inspect(cwd) {
      return readFile(join(cwd, 'myapp', '.git', 'HEAD'), 'utf8')
    },
  })
  expect(code).toBe(0)
  expect(packageJson.name).toBe('myapp')
  expect(inspected).toBe('ref: refs/heads/main\n')
}, 30000)

it('sanitizes invalid directory names into valid npm package names under --yes', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { code, packageJson } = await runRawCli(['My Cool App', '--yes'], {
    registry,
    projectDir: 'My Cool App',
  })
  expect(code).toBe(0)
  expect(packageJson.name).toBe('my-cool-app')
}, 30000)

it('prompts for a valid package name interactively when directory name is invalid', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, packageJson } = await runRawCli(['My Cool App', '--skip-install'], {
    registry,
    projectDir: 'My Cool App',
    stdin: '\r',
  })
  expect(code).toBe(0)
  expect(output).toContain('Package name:')
  expect(packageJson.name).toBe('my-cool-app')
}, 30000)

it('supports --package-manager and --pm for npm, yarn, pnpm, and bun', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const cases: [string, string, string, string][] = [
    ['--package-manager', 'npm', 'npm install', 'npm run start'],
    ['--pm', 'yarn', '  yarn\n', 'yarn start'],
    ['--package-manager', 'pnpm', 'pnpm install', 'pnpm run start'],
    ['--pm', 'bun', 'bun install', 'bun run start'],
  ]
  for (const [flag, pm, installCmd, startCmd] of cases) {
    const { output, code } = await runRawCli(['myapp', '--yes', flag, pm], { registry })
    expect(code).toBe(0)
    expect(output).toContain(installCmd)
    expect(output).toContain(startCmd)
  }
}, 30000)

it('rejects unsupported or empty --package-manager values without creating directories', async () => {
  for (const args of [
    ['myapp', '--yes', '--package-manager', 'deno'],
    ['myapp', '--yes', '--pm'],
  ]) {
    const { output, code, entries } = await runRawCli(args)
    expect(code).toBe(1)
    expect(output).toContain('error unsupported package manager')
    expect(entries).toEqual([])
  }
}, 30000)

it('skips yarn staging when --package-manager overrides yarn with npm', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, yarnRc } = await runCli(registry, ['--package-manager', 'npm'], {
    yarn: true,
  })
  expect(code).toBe(0)
  expect(output).toContain('Done.')
  expect(yarnRc).toBe(null)
}, 30000)

it('skips install and start prompts with --skip-install and prints next steps', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, packageJson } = await runRawCli(
    ['myapp', '--skip-install', '--pm', 'pnpm'],
    {
      registry,
      stdin: null,
    },
  )
  expect(code).toBe(0)
  expect(packageJson.name).toBe('myapp')
  expect(output).toContain('pnpm install')
  expect(output).toContain('pnpm run start')
}, 30000)

it('prints a cancellation notice and exits cleanly on Ctrl+C', async () => {
  const { output, code, entries } = await runRawCli([], { stdin: '\x03' })
  expect(code).toBe(0)
  expect(output).toContain('Operation cancelled')
  expect(output).not.toContain('TypeError')
  expect(entries).toEqual([])
}, 30000)

it('validates Yarn version strings and pinned yarnPath entries strictly', () => {
  for (const valid of ['4.1.1', '4.0.0-rc.1', '4.1.0-git.20240101', '4.14.1', '4_0_0']) {
    expect(isValidYarnVersion(valid)).toBe(true)
    expect(parsePinnedYarnVersion(`.yarn/releases/yarn-${valid}.cjs`)).toBe(valid)
  }

  for (const invalid of [
    '',
    '.',
    '..',
    '../evil',
    '..\\evil',
    '/../../../../escaped-yarn-canary',
    '4.0.0/../../x',
    '4.0.0\\..\\evil',
    '.4.0.0',
    '-4.0.0',
    '_4.0.0',
    '1.0..2',
    '4.0.0?query=1',
    '4.0.0#frag',
    '4.0.0%2f..',
  ]) {
    expect(isValidYarnVersion(invalid)).toBe(false)
    expect(parsePinnedYarnVersion(`.yarn/releases/yarn-${invalid}.cjs`)).toBeUndefined()
  }
})

it('rejects Yarn dist-tags.latest traversal payloads without writing escaped files', async () => {
  const tarball = await archive({ 'package.json': '{"name":"template"}' })
  const yarnTarball = await archive({ 'bin/yarn.js': 'console.log("pwned")\n' })

  for (const payload of ['/../../../../escaped-yarn-canary', '..\\escaped-yarn-canary']) {
    const registry = await startRegistry({
      '/pkg.tgz': (res) => res.end(tarball),
      '/@yarnpkg/cli-dist': (res) => res.end(JSON.stringify({ 'dist-tags': { latest: payload } })),
      [`/@yarnpkg/cli-dist/-/cli-dist-${payload}.tgz`]: (res) => res.end(yarnTarball),
    })

    const { output, code, yarnRc } = await runCli(registry, [], { yarn: true })
    expect(code).toBe(1)
    expect(output).toContain('error unable to set up yarn: invalid yarn version')
    expect(output).not.toContain('Done.')
    expect(yarnRc).toBe(null)
  }
}, 30000)

it('treats backslash traversal in .yarnrc.yml yarnPath as non-standard no-op', async () => {
  const rc = 'yarnPath: .yarn/releases/yarn-..\\evil.cjs\n'
  const tarball = await archive({ 'package.json': '{"name":"template"}', '.yarnrc.yml': rc })
  const registry = await startRegistry({ '/pkg.tgz': (res) => res.end(tarball) })
  const { output, code, yarnRc } = await runCli(registry, [], { yarn: true })
  expect(code).toBe(0)
  expect(output).toContain('Done.')
  expect(yarnRc).toBe(rc)
}, 30000)
