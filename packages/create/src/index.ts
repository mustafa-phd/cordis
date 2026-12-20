import { access, copyFile, mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { execSync } from 'node:child_process'
import { basename, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { Readable } from 'node:stream'
import * as tar from 'tar'
import * as yaml from 'js-yaml'
import envPaths from 'env-paths'
import getRegistry from 'get-registry'
import parse from 'yargs-parser'
import prompts from 'prompts'
import which from 'which-pm-runs'
import kleur from 'kleur'

const paths = envPaths('create-cordis', { suffix: '' })

let project: string
let rootDir: string

const PACKAGE_MANAGERS = ['npm', 'yarn', 'pnpm', 'bun'] as const
type PackageManager = (typeof PACKAGE_MANAGERS)[number]

const cwd = process.cwd()
const argv = parse(process.argv.slice(2), {
  alias: {
    forced: ['f'],
    git: ['g'],
    help: ['h'],
    mirror: ['m'],
    'package-manager': ['pm'],
    prod: ['p'],
    ref: ['r'],
    template: ['t'],
    version: ['v'],
    yes: ['y'],
  },
  boolean: ['forced', 'git', 'help', 'prod', 'skip-install', 'version', 'yes'],
  string: ['mirror', 'package-manager', 'ref', 'template'],
})

function supports(command: string) {
  try {
    execSync(command, { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
}

function isENOENT(error: unknown) {
  return (error as NodeJS.ErrnoException | undefined)?.code === 'ENOENT'
}

const promptOptions: prompts.Options = {
  onCancel() {
    console.log(kleur.red('✖') + ' Operation cancelled')
    process.exit(0)
  },
}

function isValidPackageName(projectName: string) {
  return /^(?:@[a-z\d\-*~][a-z\d\-*._~]*\/)?[a-z\d\-~][a-z\d\-._~]*$/.test(projectName)
}

function toValidPackageName(projectName: string) {
  return projectName
    .trim()
    .toLowerCase()
    .replace(/\s+/g, '-')
    .replace(/^[._]+/, '')
    .replace(/[^a-z\d\-~]+/g, '-')
}

async function confirm(message: string) {
  const { yes } = await prompts(
    {
      type: 'confirm',
      name: 'yes',
      initial: true,
      message,
    },
    promptOptions,
  )
  return Boolean(yes)
}

interface YarnRc {
  yarnPath?: string
  [key: string]: any
}

interface StageYarnAgent {
  name: string
  version?: string
}

interface StageYarnOptions {
  rootDir: string
  registry: string
  agent: StageYarnAgent | undefined
  cacheDir?: string
  tempDir?: string
  fetcher?: typeof fetch
}

const YARN_PATH_PREFIX = '.yarn/releases/yarn-'
const YARN_PATH_SUFFIX = '.cjs'

function isAsciiAlnum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  )
}

/** Validates a Yarn version string using strict ASCII checks without regexes. */
export function isValidYarnVersion(version: string): boolean {
  if (version.length === 0) return false
  if (!isAsciiAlnum(version.charCodeAt(0))) return false
  let prevDot = false
  for (let i = 1; i < version.length; i++) {
    const code = version.charCodeAt(i)
    if (code === 46) {
      // '.'
      if (prevDot) return false
      prevDot = true
    } else if (isAsciiAlnum(code) || code === 95 || code === 45) {
      // alphanumeric, '_', '-'
      prevDot = false
    } else {
      return false
    }
  }
  return true
}

/** Extracts `<version>` from a standard `.yarn/releases/yarn-<version>.cjs` path. */
export function parsePinnedYarnVersion(yarnPath: string): string | undefined {
  if (!yarnPath.startsWith(YARN_PATH_PREFIX) || !yarnPath.endsWith(YARN_PATH_SUFFIX)) {
    return undefined
  }
  const start = YARN_PATH_PREFIX.length
  const end = yarnPath.length - YARN_PATH_SUFFIX.length
  if (end <= start) return undefined
  const version = yarnPath.slice(start, end)
  return isValidYarnVersion(version) ? version : undefined
}

function resolveContainedChild(parentDir: string, fileName: string): string {
  if (
    !fileName ||
    fileName === '.' ||
    fileName === '..' ||
    fileName.includes('/') ||
    fileName.includes('\\')
  ) {
    throw new Error(`unsafe yarn path: ${fileName}`)
  }
  const base = resolvePath(parentDir)
  const target = resolvePath(base, fileName)
  const rel = relative(base, target)
  if (
    !rel ||
    rel !== fileName ||
    rel === '.' ||
    rel === '..' ||
    rel.startsWith(`..${sep}`) ||
    rel.includes('/') ||
    rel.includes('\\') ||
    isAbsolute(rel)
  ) {
    throw new Error(`unsafe yarn path: ${fileName}`)
  }
  return target
}

/**
 * Set up a yarn binary in `rootDir` per the following spec.
 * Once setup is required, failures reject instead of silently skipping it.
 *
 * 1. `package.json` has `packageManager` → no-op (the template opted into a
 *    specific toolchain; respect it).
 * 2. Caller isn't yarn (or is unknown) → no-op.
 * 3. Caller is yarn AND `.yarnrc.yml` pins a recognizable `yarnPath`
 *    (`.yarn/releases/yarn-<v>.cjs`):
 *      - Pinned binary already on disk → no-op.
 *      - Binary missing → fetch exactly that version and stage it.
 * 4. Caller is yarn 1.x AND no yarnPath is declared → fetch
 *    `@yarnpkg/cli-dist` at dist-tag `latest`, inject yarnPath into the rc,
 *    stage the binary. This is the path that lets a global yarn 1 delegate
 *    to a modern yarn on a template that didn't declare one.
 * 5. Any other yarn case (2+/3+/4+ without yarnPath, or yarnPath with a
 *    non-standard path) → no-op.
 */
async function stageYarnBin(options: StageYarnOptions): Promise<void> {
  const { rootDir: dir, registry, agent, fetcher = fetch } = options
  const cacheDir = options.cacheDir ?? join(paths.cache, '.yarn/releases')
  const tempDir = options.tempDir ?? join(paths.temp, '@yarnpkg/cli-dist')

  let pkg: any
  try {
    pkg = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8'))
  } catch {
    return
  }
  // Rule 1.
  if (pkg.packageManager) return
  // Rule 2.
  if (agent?.name !== 'yarn') return

  const rcPath = join(dir, '.yarnrc.yml')
  let rc: YarnRc = {}
  try {
    const loaded = yaml.load(await readFile(rcPath, 'utf8')) ?? {}
    if (typeof loaded !== 'object' || Array.isArray(loaded)) return
    rc = loaded as YarnRc
  } catch (error) {
    // Same for one we cannot read or parse: only a missing file means "no rc".
    if (!isENOENT(error)) return
  }

  const pinned = typeof rc.yarnPath === 'string' ? parsePinnedYarnVersion(rc.yarnPath) : undefined
  const targetDir = join(dir, '.yarn/releases')
  let version: string
  let writeRc = false

  if (rc.yarnPath) {
    // Rule 3. Non-standard yarnPath — we can't know which cli-dist version to
    // fetch, so stay hands off.
    if (!pinned) return
    const targetFile = resolveContainedChild(targetDir, `yarn-${pinned}.cjs`)
    try {
      await access(targetFile)
      return
    } catch {
      version = pinned
    }
  } else {
    // Rule 4 vs 5. Only yarn 1.x without yarnPath triggers auto-latest.
    if (!agent.version?.startsWith('1.')) return
    const url = `${registry}/@yarnpkg/cli-dist`
    const resp = await fetcher(url)
    if (!resp.ok) {
      throw new Error(
        `request failed with status code ${resp.status} ${resp.statusText} from ${url}`,
      )
    }
    const meta = (await resp.json()) as any
    version = meta?.['dist-tags']?.latest
    if (typeof version !== 'string' || !version) {
      throw new Error('no latest version from @yarnpkg/cli-dist')
    }
    if (!isValidYarnVersion(version)) {
      throw new Error(`invalid yarn version from @yarnpkg/cli-dist: ${version}`)
    }
    rc.yarnPath = `.yarn/releases/yarn-${version}.cjs`
    writeRc = true
  }

  // Shared cache so we don't redownload across scaffolds.
  const fileName = `yarn-${version}.cjs`
  const cacheFile = resolveContainedChild(cacheDir, fileName)
  const targetFile = resolveContainedChild(targetDir, fileName)
  try {
    await access(cacheFile)
  } catch {
    await mkdir(tempDir, { recursive: true })
    await mkdir(cacheDir, { recursive: true })
    const url = `${registry}/@yarnpkg/cli-dist/-/cli-dist-${version}.tgz`
    const resp = await fetcher(url)
    if (!resp.ok) {
      throw new Error(
        `request failed with status code ${resp.status} ${resp.statusText} from ${url}`,
      )
    }
    await new Promise<void>((resolve, reject) => {
      // an aborted body errors on the source, which `pipe` does not forward
      const stream = Readable.fromWeb(resp.body as any)
        .on('error', reject)
        .pipe(
          tar.extract(
            {
              cwd: tempDir,
              strip: 2,
            },
            ['package/bin/yarn.js'],
          ),
        )
      stream.on('finish', resolve)
      stream.on('error', reject)
    })
    // https://github.com/satorijs/satori/issues/305
    await copyFile(resolveContainedChild(tempDir, 'yarn.js'), cacheFile)
    await rm(tempDir, { recursive: true })
  }

  await mkdir(targetDir, { recursive: true })
  await copyFile(cacheFile, targetFile)

  if (writeRc) {
    await writeFile(rcPath, yaml.dump(rc))
  }
}

function isTimeoutError(error: unknown) {
  const cause = (error as { cause?: { name?: string } } | undefined)?.cause?.name
  return (
    (error as Error | undefined)?.name === 'TimeoutError' ||
    cause === 'HeadersTimeoutError' ||
    cause === 'BodyTimeoutError'
  )
}

export interface ScaffoldOptions {
  /** Framework display name used in prompts and banner output. */
  name?: string
  /** Scaffolder version printed in the banner. */
  version?: string
  /** Default npm template package name when `--template` is not passed. */
  template?: string
  /** Network request timeout in milliseconds. */
  timeout?: number
}

class Scaffold {
  registry?: string
  explicitPackageManager?: PackageManager

  constructor(public options: ScaffoldOptions = {}) {}

  private defaultProjectName() {
    return `${this.options.name || 'cordis'}-app`
  }

  private resolveExplicitPackageManager(): PackageManager | undefined {
    if (argv.packageManager === undefined) return undefined
    const raw = Array.isArray(argv.packageManager)
      ? argv.packageManager.at(-1)
      : argv.packageManager
    const pm = String(raw).trim()
    if (!PACKAGE_MANAGERS.includes(pm as PackageManager)) {
      console.log(
        kleur.red('error') +
          ` unsupported package manager${pm ? ` ${pm}` : ''}. Supported: ${PACKAGE_MANAGERS.join(', ')}`,
      )
      process.exit(1)
    }
    return pm as PackageManager
  }

  private getPackageManager() {
    return this.explicitPackageManager ?? which()?.name ?? 'npm'
  }

  async getName() {
    if (argv._[0]) return '' + argv._[0]
    const defaultName = this.defaultProjectName()
    if (argv.yes) return defaultName
    const { name } = await prompts(
      {
        type: 'text',
        name: 'name',
        message: 'Project name:',
        initial: defaultName,
      },
      promptOptions,
    )
    if (typeof name !== 'string' || !name.trim()) {
      process.exit(0)
    }
    return name.trim()
  }

  async prepare() {
    const stats = await stat(rootDir).catch(() => null)
    if (!stats) return mkdir(rootDir, { recursive: true })

    const isDir = stats.isDirectory()
    let message: string
    let errorMessage: string
    if (isDir) {
      const files = await readdir(rootDir)
      if (!files.length || (files.length === 1 && files[0] === '.git')) return
      message = `  Target directory "${project}" is not empty.`
      errorMessage = ` target directory "${project}" is not empty. Pass --forced to overwrite.`
    } else {
      message = `  Target "${project}" is not a directory.`
      errorMessage = ` target "${project}" is not a directory. Pass --forced to overwrite.`
    }

    if (!argv.forced) {
      if (argv.yes) {
        console.log(kleur.red('error') + errorMessage)
        process.exit(1)
      }
      console.log(kleur.yellow(message))
      const yes = await confirm('Remove existing files and continue?')
      if (!yes) process.exit(0)
    }

    if (isDir) {
      for (const file of await readdir(rootDir)) {
        if (file === '.git') continue
        await rm(join(rootDir, file), { recursive: true, force: true })
      }
    } else {
      await rm(rootDir, { recursive: true })
      await mkdir(rootDir, { recursive: true })
    }
  }

  async scaffold() {
    const hasMirror = argv.mirror !== undefined
    const rawMirror = Array.isArray(argv.mirror) ? argv.mirror.at(-1) : argv.mirror
    const registry = hasMirror ? String(rawMirror).trim() : await getRegistry()
    if (!hasMirror && !registry) {
      console.log(kleur.red('error') + ' unable to detect npm registry')
      process.exit(1)
    }
    // A registry without a scheme can still parse as a url, with its host read
    // as the scheme (`localhost:4873`).
    if (!registry || !/^https?:\/\//i.test(registry)) {
      console.log(kleur.red('error') + ` invalid npm registry${registry ? ` ${registry}` : ''}`)
      process.exit(1)
    }

    this.registry = registry.replace(/\/+$/, '')
    console.log(kleur.dim('  Registry server: ') + this.registry)

    console.log(kleur.dim('  Scaffolding project in ') + project + kleur.dim(' ...'))
    const template = argv.template || this.options.template

    const metaUrl = `${this.registry}/${template}`
    const resp1 = await this.fetchOrExit(metaUrl)
    const remote = await resp1.json().catch((error) => {
      if (error instanceof SyntaxError) return null
      console.log(
        kleur.red('error') +
          ` ${isTimeoutError(error) ? 'timed out downloading' : 'unable to download'} ${metaUrl}`,
      )
      process.exit(1)
    })
    if (!remote) {
      console.log(kleur.red('error') + ` invalid registry response from ${metaUrl}`)
      process.exit(1)
    }
    const version = remote['dist-tags']?.[argv.ref || 'latest']
    // an unknown tag and a version the mirror has not caught up to both land
    // here, so the message names what is missing rather than guessing which
    const tarball = remote.versions?.[version]?.dist?.tarball
    if (!tarball) {
      console.log(kleur.red('error') + ` no tarball for ${argv.ref || 'latest'}`)
      process.exit(1)
    }

    const resp2 = await this.fetchOrExit(tarball)
    const failure = await new Promise<string | undefined>((resolve) => {
      const source = Readable.fromWeb(resp2.body as any)
      // an aborted body errors on the source, which `pipe` does not forward;
      // it is a failed download, while an error from tar is a bad archive
      source.on('error', (error) => {
        resolve(
          `${isTimeoutError(error) ? 'timed out downloading' : 'unable to download'} ${tarball}`,
        )
      })
      const stream = source.pipe(
        tar.extract({
          cwd: rootDir,
          newer: true,
          strip: 1,
        }),
      )
      stream.on('finish', () => resolve(undefined))
      stream.on('error', () => resolve(`invalid tarball from ${tarball}`))
    }).catch(() => `invalid tarball from ${tarball}`)
    if (failure) {
      console.log(kleur.red('error') + ` ${failure}`)
      process.exit(1)
    }

    try {
      const detectedAgent = which()
      const agent = this.explicitPackageManager
        ? this.explicitPackageManager === 'yarn'
          ? detectedAgent?.name === 'yarn'
            ? detectedAgent
            : { name: 'yarn' }
          : { name: this.explicitPackageManager }
        : detectedAgent
      await stageYarnBin({
        rootDir,
        registry: this.registry,
        agent,
        fetcher: (url, init) =>
          fetch(url, {
            ...init,
            signal: this.options.timeout ? AbortSignal.timeout(this.options.timeout) : undefined,
          }),
      })
    } catch (error) {
      console.log(
        kleur.red('error') +
          ` unable to set up yarn: ${isTimeoutError(error) ? 'timed out' : (error as Error).message}`,
      )
      process.exit(1)
    }
    await this.writePackageJson(template)
    console.log(kleur.green('  Done.\n'))
  }

  private async fetchOrExit(url: string) {
    // The tarball url comes from the registry response and may be malformed.
    if (!URL.canParse(url)) {
      console.log(kleur.red('error') + ` invalid url ${url}`)
      process.exit(1)
    }
    let resp: Response
    try {
      // A registry that accepts the request and never answers is bounded by fetch's own
      // 5-minute default (UND_ERR_HEADERS_TIMEOUT), so the CLI names it rather than the bare cause.
      resp = await fetch(url, {
        signal: this.options.timeout ? AbortSignal.timeout(this.options.timeout) : undefined,
      })
    } catch (error) {
      // A timeout and an unreachable host are different causes
      console.log(
        kleur.red('error') +
          ` ${isTimeoutError(error) ? 'timed out waiting for' : 'unable to reach'} ${url}`,
      )
      process.exit(1)
    }
    // Name the url: the registry and the tarball host share this message.
    if (!resp.ok) {
      const { status, statusText } = resp
      console.log(
        `${kleur.red('error')} request failed with status code ${status} ${statusText} from ${url}`,
      )
      process.exit(1)
    }
    return resp
  }

  async writePackageJson(template: string) {
    const filename = join(rootDir, 'package.json')
    let meta: any
    try {
      meta = JSON.parse(await readFile(filename, 'utf8'))
    } catch {
      console.log(kleur.red('error') + ` invalid package.json from ${template}`)
      process.exit(1)
    }
    let packageName = project
    if (!isValidPackageName(packageName)) {
      const sanitized = toValidPackageName(packageName)
      const fallback = isValidPackageName(sanitized) ? sanitized : this.defaultProjectName()
      if (argv.yes) {
        packageName = fallback
      } else {
        const res = await prompts(
          {
            type: 'text',
            name: 'packageName',
            message: 'Package name:',
            initial: fallback,
            validate: (dir: string) => isValidPackageName(dir) || 'Invalid package.json name',
          },
          promptOptions,
        )
        if (typeof res.packageName !== 'string' || !res.packageName.trim()) {
          process.exit(0)
        }
        packageName = res.packageName.trim()
      }
    }
    meta.name = packageName
    if (argv.prod) {
      // https://github.com/koishijs/koishi/issues/994
      // Do not use `NODE_ENV` or `--production` flag.
      // Instead, simply remove `devDependencies` and `workspaces`.
      delete meta.workspaces
      delete meta.devDependencies
    }
    await writeFile(filename, JSON.stringify(meta, null, 2) + '\n')
  }

  async initGit() {
    if (!argv.git || !supports('git --version')) return
    console.log(kleur.dim('  Initializing git repository ...'))
    execSync('git init', { stdio: 'ignore', cwd: rootDir })
    console.log(kleur.green('  Done.\n'))
  }

  private printNextSteps(agent: string, installed: boolean) {
    console.log(kleur.dim('  You can start it later by:\n'))
    if (rootDir !== cwd) {
      const related = relative(cwd, rootDir)
      console.log(kleur.blue(`  cd ${kleur.bold(related)}`))
    }
    if (!installed) {
      console.log(kleur.blue(`  ${agent === 'yarn' ? 'yarn' : `${agent} install`}`))
    }
    console.log(kleur.blue(`  ${agent === 'yarn' ? 'yarn start' : `${agent} run start`}`))
    console.log()
  }

  async install() {
    const agent = this.getPackageManager()
    if (argv.skipInstall || argv.yes) {
      this.printNextSteps(agent, false)
      return
    }

    const shouldInstall = await confirm('Install dependencies now?')
    if (!shouldInstall) {
      this.printNextSteps(agent, false)
      return
    }

    execSync([agent, 'install'].join(' '), { stdio: 'inherit', cwd: rootDir })

    const shouldStart = await confirm('Start the application now?')
    if (shouldStart) {
      execSync([agent, 'run', 'start'].join(' '), { stdio: 'inherit', cwd: rootDir })
    } else {
      this.printNextSteps(agent, true)
    }
  }

  printHelp() {
    const cmd = this.options.name ? `create-${this.options.name}` : 'create-cordis'
    console.log(
      [
        `Usage: ${cmd} [options] [project-name]`,
        '',
        'Options:',
        '  -f, --forced                      Overwrite target directory if it exists',
        '  -g, --git                         Initialize a git repository',
        '  -h, --help                        Display this help message',
        '  -m, --mirror <url>                Specify a custom npm registry mirror',
        '  -p, --prod                        Remove devDependencies and workspaces from package.json',
        '      --pm, --package-manager <pm>  Specify package manager (npm, yarn, pnpm, bun)',
        '  -r, --ref <tag>                   Specify a template dist-tag (default: latest)',
        '      --skip-install                Skip dependency installation',
        '  -t, --template <pkg>              Specify a template package name',
        '  -v, --version                     Display version number',
        '  -y, --yes                         Skip interactive prompts and skip installation',
      ].join('\n'),
    )
  }

  async start() {
    if (argv.help) {
      this.printHelp()
      return
    }
    if (argv.version) {
      console.log(this.options.version ?? '')
      return
    }

    this.explicitPackageManager = this.resolveExplicitPackageManager()

    console.log()
    console.log(
      `  ${kleur.bold(`create ${this.options.name}`)}  ${kleur.blue(`v${this.options.version}`)}`,
    )
    console.log()

    const name = await this.getName()
    rootDir = join(cwd, name)
    project = basename(rootDir)

    await this.prepare()
    await this.scaffold()
    await this.initGit()
    await this.install()
  }
}

/** Interactively scaffold a new Cordis application from a template package. */
export default function scaffold(options: ScaffoldOptions = {}) {
  return new Scaffold(options).start()
}
