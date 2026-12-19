import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { Context } from 'cordis'
import { Cli, CliSyntaxError, Command, Input } from '@cordisjs/cli'

const ctx = new Context()

beforeAll(async () => {
  await ctx.use(Cli)
})

describe('CLI Service', () => {
  describe('builtin types', () => {
    it('should have string type', () => {
      const type = ctx.std.cli['_builtin']['string']!
      expect(type.parse('hello')).to.equal('hello')
    })

    it('should have text type (greedy)', () => {
      const type = ctx.std.cli['_builtin']['text']!
      expect(type.greedy).toBe(true)
      expect(type.parse('hello world')).to.equal('hello world')
    })

    it('should have boolean type', () => {
      const type = ctx.std.cli['_builtin']['boolean']!
      expect(type.parse('')).toBe(true)
    })

    it('should have number type', () => {
      const type = ctx.std.cli['_builtin']['number']!
      expect(type.parse('42')).to.equal(42)
      expect(type.parse('-3.14')).to.equal(-3.14)
      expect(type.numeric).toBe(true)
      expect(() => type.parse('abc')).to.throw()
    })

    it('should have integer type', () => {
      const type = ctx.std.cli['_builtin']['integer']!
      expect(type.parse('42')).to.equal(42)
      expect(type.parse('-5')).to.equal(-5)
      expect(() => type.parse('3.14')).to.throw()
      expect(() => type.parse('abc')).to.throw()
    })

    it('should have posint type', () => {
      const type = ctx.std.cli['_builtin']['posint']!
      expect(type.parse('1')).to.equal(1)
      expect(() => type.parse('0')).to.throw()
      expect(() => type.parse('-1')).to.throw()
    })

    it('should have natural type', () => {
      const type = ctx.std.cli['_builtin']['natural']!
      expect(type.parse('0')).to.equal(0)
      expect(type.parse('1')).to.equal(1)
      expect(() => type.parse('-1')).to.throw()
    })

    it('should have date type', () => {
      const type = ctx.std.cli['_builtin']['date']!
      const result = type.parse('2026-01-01')
      expect(result).to.be.instanceOf(Date)
      expect(() => type.parse('not-a-date')).to.throw(CliSyntaxError, /invalid date/)
    })

    it('should throw CliSyntaxError with descriptive messages on invalid values', () => {
      const builtin = ctx.std.cli['_builtin']
      expect(() => builtin['number']!.parse('abc')).to.throw(CliSyntaxError, /invalid number/)
      expect(() => builtin['integer']!.parse('3.14')).to.throw(CliSyntaxError, /invalid integer/)
      expect(() => builtin['posint']!.parse('0')).to.throw(
        CliSyntaxError,
        /invalid positive integer/,
      )
      expect(() => builtin['natural']!.parse('-1')).to.throw(
        CliSyntaxError,
        /invalid natural number/,
      )
      expect(() => builtin['date']!.parse('invalid')).to.throw(CliSyntaxError, /invalid date/)
    })
  })

  describe('custom types', () => {
    it('should define and dispose custom types', () => {
      const dispose = ctx.std.cli.define('string', (s) => s.toUpperCase())
      expect(ctx.std.cli['_builtin']['string']!.parse('hello')).to.equal('HELLO')
      dispose()
      // after dispose, string type should be removed
      expect(ctx.std.cli['_builtin']['string']).toBeUndefined()
    })
  })

  describe('parseType', () => {
    it('should handle regex type', () => {
      const type = ctx.std.cli['parseType'](/^\d+$/)
      expect(type.parse('123')).to.equal('123')
      expect(() => type.parse('abc')).to.throw(CliSyntaxError, /invalid value/)
    })

    it('should handle array type (enum)', () => {
      const type = ctx.std.cli['parseType'](['foo', 'bar', 'baz'] as const)
      expect(type.parse('foo')).to.equal('foo')
      expect(() => type.parse('qux')).to.throw(CliSyntaxError, /expected one of: foo, bar, baz/)
    })

    it('should report the requested name for unknown types', () => {
      expect(() => ctx.std.cli.command('demo <x:bogus>')).to.throw('unknown type "bogus"')
    })

    it('should handle function type', () => {
      const type = ctx.std.cli['parseType']((s: string) => parseInt(s))
      expect(type.parse('42')).to.equal(42)
    })

    it('should handle undefined (default to string)', () => {
      const type = ctx.std.cli['parseType'](undefined)
      expect(type.parse('hello')).to.equal('hello')
    })
  })
})

describe('Command Registration', () => {
  it('should register a command', () => {
    const cmd = ctx.std.cli.command('test-reg-1')
    expect(ctx.std.cli['_aliases']['test-reg-1']).toBeDefined()
    cmd.dispose()
  })

  it('should hyphenate command name', () => {
    const cmd = ctx.std.cli.command('fooBar')
    expect(ctx.std.cli['_aliases']['foo-bar']).toBeDefined()
    cmd.dispose()
  })

  it('should register command with arguments', () => {
    const cmd = ctx.std.cli.command('greet <name> [greeting]')
    expect(cmd['_arguments']).to.have.length(2)
    expect(cmd['_arguments'][0].name).to.equal('name')
    expect(cmd['_arguments'][0].required).toBe(true)
    expect(cmd['_arguments'][1].name).to.equal('greeting')
    expect(cmd['_arguments'][1].required).toBe(false)
    cmd.dispose()
  })

  it('should register variadic arguments', () => {
    const cmd = ctx.std.cli.command('echo [...messages]')
    expect(cmd['_arguments']).to.have.length(1)
    expect(cmd['_arguments'][0].variadic).toBe(true)
    cmd.dispose()
  })

  it('should register typed arguments', () => {
    const cmd = ctx.std.cli.command('add <a:number> <b:number>')
    expect(cmd['_arguments']).to.have.length(2)
    expect(cmd['_arguments'][0].numeric).toBe(true)
    cmd.dispose()
  })
})

describe('Command Options', () => {
  let cmd: Command

  beforeEach(() => {
    cmd = ctx.std.cli.command('opt-test <foo>')
  })

  afterEach(() => {
    cmd.dispose()
  })

  it('should register boolean option', () => {
    cmd.option('-v, --verbose')
    expect(cmd['_optionDict']['verbose']).toBeDefined()
    expect(cmd['_optionDict']['v']).toBeDefined()
  })

  it('should register option with argument', () => {
    cmd.option('-o, --output <path>')
    const opt = cmd['_optionDict']['output']!
    expect(opt.param).toBeDefined()
    expect(opt.param!.name).to.equal('path')
  })

  it('should register typed option', () => {
    cmd.option('-n, --count <n:number>')
    const opt = cmd['_optionDict']['count']!
    expect(opt.param!.numeric).toBe(true)
  })

  it('should register option with explicit type', () => {
    cmd.option('-p, --port <port>', { type: 'number' })
    const opt = cmd['_optionDict']['port']!
    expect(opt.param!.numeric).toBe(true)
    expect(opt.param!.name).to.equal('port')
    expect(opt.param!.type).to.equal('number')
  })

  it('should reject duplicate options', () => {
    cmd.option('-v, --verbose')
    expect(() => cmd.option('-v')).to.throw('duplicate option')
  })

  it('should reject invalid short option (multi-char with single dash)', () => {
    expect(() => cmd.option('-verbose')).to.throw('invalid option name')
  })

  it('should reject option with multiple arguments', () => {
    expect(() => cmd.option('--range <start> <end>')).to.throw(
      'option accepts at most one argument',
    )
  })

  it('should require argument for typed option', () => {
    expect(() => cmd.option('--verbose', { type: 'number' })).to.throw(
      'option with type requires argument',
    )
  })

  it('should register option with default', () => {
    cmd.option('-p, --port <port:number>', { default: 8080 })
    const opt = cmd['_optionDict']['port']!
    expect(opt.default).to.equal(8080)
  })
})

describe('Command Parsing', () => {
  describe('basic arguments', () => {
    it('should parse required arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-1 <name>')
      const input = new Input.String('hello')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal(['hello'])
      cmd.dispose()
    })

    it('should parse optional arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-2 [name]')
      const input = new Input.String('world')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal(['world'])
      cmd.dispose()
    })

    it('should parse multiple arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-3 <src> <dst>')
      const input = new Input.String('a.txt b.txt')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal(['a.txt', 'b.txt'])
      cmd.dispose()
    })

    it('should parse typed arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-4 <a:number> <b:number>')
      const input = new Input.String('3 4')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal([3, 4])
      cmd.dispose()
    })

    it('should parse variadic arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-5 [...msgs]')
      const input = new Input.String('a b c')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal(['a', 'b', 'c'])
      cmd.dispose()
    })

    it('should throw on missing required arguments', () => {
      const cmd = ctx.std.cli.command('parse-test-6 <a> <b>')
      const input = new Input.String('only-one')
      expect(() => cmd.parse(input)).to.throw('missing arguments')
      cmd.dispose()
    })
  })

  describe('option parsing', () => {
    it('should parse long boolean option', () => {
      const cmd = ctx.std.cli.command('opt-parse-1')
      cmd.option('--verbose')
      const input = new Input.String('--verbose')
      const { options } = cmd.parse(input)
      expect(options['verbose']).toBe(true)
      cmd.dispose()
    })

    it('should parse short boolean option', () => {
      const cmd = ctx.std.cli.command('opt-parse-2')
      cmd.option('-v, --verbose')
      const input = new Input.String('-v')
      const { options } = cmd.parse(input)
      expect(options['verbose']).toBe(true)
      cmd.dispose()
    })

    it('should parse option with value', () => {
      const cmd = ctx.std.cli.command('opt-parse-3')
      cmd.option('-o, --output <path>')
      const input = new Input.String('--output /tmp/out')
      const { options } = cmd.parse(input)
      expect(options['output']).to.equal('/tmp/out')
      cmd.dispose()
    })

    it('should parse option with = syntax', () => {
      const cmd = ctx.std.cli.command('opt-parse-4')
      cmd.option('-o, --output <path>')
      const input = new Input.String('--output=/tmp/out')
      const { options } = cmd.parse(input)
      expect(options['output']).to.equal('/tmp/out')
      cmd.dispose()
    })

    it('should parse typed option', () => {
      const cmd = ctx.std.cli.command('opt-parse-5')
      cmd.option('-p, --port <port:number>')
      const input = new Input.String('--port 3000')
      const { options } = cmd.parse(input)
      expect(options['port']).to.equal(3000)
      cmd.dispose()
    })

    it('should apply default values', () => {
      const cmd = ctx.std.cli.command('opt-parse-6')
      cmd.option('-p, --port <port:number>', { default: 8080 })
      const input = new Input.String('')
      const { options } = cmd.parse(input)
      expect(options['port']).to.equal(8080)
      cmd.dispose()
    })

    it('should parse combined short options', () => {
      const cmd = ctx.std.cli.command('opt-parse-7')
      cmd.option('-a, --alpha')
      cmd.option('-b, --beta <val:number>')
      const input = new Input.String('-ab 42')
      const { options } = cmd.parse(input)
      expect(options['alpha']).toBe(true)
      expect(options['beta']).to.equal(42)
      cmd.dispose()
    })

    it('should parse combined short options with =', () => {
      const cmd = ctx.std.cli.command('opt-parse-8')
      cmd.option('-a, --alpha')
      cmd.option('-b, --beta <val:number>')
      const input = new Input.String('-ab=42')
      const { options } = cmd.parse(input)
      expect(options['alpha']).toBe(true)
      expect(options['beta']).to.equal(42)
      cmd.dispose()
    })

    it('should throw on unknown option (default)', () => {
      const cmd = ctx.std.cli.command('opt-parse-9')
      const input = new Input.String('--foo')
      expect(() => cmd.parse(input)).to.throw('unknown option')
      cmd.dispose()
    })

    it('should allow unknown options when configured', () => {
      const cmd = ctx.std.cli.command('opt-parse-10', { unknownOption: 'allow' })
      const input = new Input.String('--foo bar')
      const { options } = cmd.parse(input)
      expect(options['foo']).to.equal('bar')
      cmd.dispose()
    })

    it('should throw on missing required options', () => {
      const cmd = ctx.std.cli.command('opt-parse-11')
      cmd.option('--name <name>')
      const input = new Input.String('')
      expect(() => cmd.parse(input)).to.throw('missing options')
      cmd.dispose()
    })

    it('should throw CliSyntaxError on trailing valued option without value', () => {
      const cmd = ctx.std.cli.command('opt-parse-trailing')
      cmd.option('--port <port:number>')
      expect(() => cmd.parse(new Input.Argv(['--port']))).to.throw(
        CliSyntaxError,
        /requires a value/,
      )
      expect(() => cmd.parse(new Input.String('--port'))).to.throw(
        CliSyntaxError,
        /requires a value/,
      )
      cmd.dispose()
    })

    it('should parse optional-value option with and without value', () => {
      const cmd = ctx.std.cli.command('opt-parse-optional')
      cmd.option('--inspect [address]')
      cmd.option('-w, --watch')

      expect(cmd.parse(new Input.String('--inspect')).options['inspect']).toBe(true)
      expect(cmd.parse(new Input.String('--inspect --watch')).options).to.deep.equal({
        inspect: true,
        watch: true,
        w: true,
      })
      expect(cmd.parse(new Input.String('--inspect 127.0.0.1:9229')).options['inspect']).to.equal(
        '127.0.0.1:9229',
      )
      expect(cmd.parse(new Input.String('--inspect=0.0.0.0:9229')).options['inspect']).to.equal(
        '0.0.0.0:9229',
      )
      cmd.dispose()
    })

    it('should include closest-match suggestion for unknown option typos', () => {
      const cmd = ctx.std.cli.command('opt-parse-suggest')
      cmd.option('-w, --watch')
      cmd.option('--log-level <level>', { default: 'info' })

      expect(() => cmd.parse(new Input.String('--watc'))).to.throw(
        CliSyntaxError,
        /unknown option: "--watc"\. Did you mean "--watch"\?/,
      )
      expect(() => cmd.parse(new Input.String('--log-levl debug'))).to.throw(
        CliSyntaxError,
        /unknown option: "--log-levl"\. Did you mean "--log-level"\?/,
      )
      expect(() => cmd.parse(new Input.String('--completely-unrelated'))).to.throw(
        CliSyntaxError,
        /^unknown option: "--completely-unrelated"$/,
      )
      cmd.dispose()
    })

    it('should parse greedy option', () => {
      const cmd = ctx.std.cli.command('opt-parse-12')
      cmd.option('--message <msg:text>')
      const input = new Input.String('--message hello world')
      const { options } = cmd.parse(input)
      expect(options['message']).to.equal('hello world')
      cmd.dispose()
    })

    it('should parse variadic option', () => {
      const cmd = ctx.std.cli.command('opt-parse-13')
      cmd.option('--tags <...tag>')
      const input = new Input.String('--tags a --tags b')
      const { options } = cmd.parse(input)
      expect(options['tags']).to.deep.equal(['a', 'b'])
      cmd.dispose()
    })

    it('should parse --no-xxx to negate boolean option', () => {
      const cmd = ctx.std.cli.command('opt-parse-14')
      cmd.option('-d, --daemon')
      const input = new Input.String('--no-daemon')
      const { options } = cmd.parse(input)
      expect(options['daemon']).toBeUndefined()
      cmd.dispose()
    })

    it('should parse --no-xxx with default true', () => {
      const cmd = ctx.std.cli.command('opt-parse-15')
      cmd.option('-d, --daemon', { default: true })
      const input = new Input.String('--no-daemon')
      const { options } = cmd.parse(input)
      expect(options['daemon']).toBeUndefined()
      cmd.dispose()
    })

    it('should parse --no-xxx with hyphenated option name', () => {
      const cmd = ctx.std.cli.command('opt-parse-16')
      cmd.option('--auto-restart')
      const input = new Input.String('--no-auto-restart')
      const { options } = cmd.parse(input)
      expect(options['autoRestart']).toBeUndefined()
      cmd.dispose()
    })

    it('should not negate when --no-xxx is a defined option', () => {
      const cmd = ctx.std.cli.command('opt-parse-17')
      cmd.option('--no-color')
      cmd.option('--color')
      const input = new Input.String('--no-color')
      const { options } = cmd.parse(input)
      expect(options['noColor']).toBe(true)
      expect(options['color']).toBeUndefined()
      cmd.dispose()
    })
  })

  describe('mixed arguments and options', () => {
    it('should parse args before options', () => {
      const cmd = ctx.std.cli.command('mixed-1 <file>')
      cmd.option('-v, --verbose')
      const input = new Input.String('foo.txt -v')
      const { args, options } = cmd.parse(input)
      expect(args).to.deep.equal(['foo.txt'])
      expect(options['verbose']).toBe(true)
      cmd.dispose()
    })

    it('should parse options before args', () => {
      const cmd = ctx.std.cli.command('mixed-2 <file>')
      cmd.option('-v, --verbose')
      const input = new Input.String('-v foo.txt')
      const { args, options } = cmd.parse(input)
      expect(args).to.deep.equal(['foo.txt'])
      expect(options['verbose']).toBe(true)
      cmd.dispose()
    })

    it('negative numbers should not be treated as options', () => {
      const cmd = ctx.std.cli.command('mixed-3 <num:number>')
      const input = new Input.String('-5')
      const { args } = cmd.parse(input)
      expect(args).to.deep.equal([-5])
      cmd.dispose()
    })
  })
})

describe('Command Aliases', () => {
  it('should register aliases', () => {
    const cmd = ctx.std.cli.command('install-test')
    cmd.alias('i-test', {})
    expect(ctx.std.cli['_aliases']['i-test']).toBeDefined()
    expect(ctx.std.cli['_aliases']['install-test']).toBeDefined()
    cmd.dispose()
  })

  it('should support alias with preset args/options', () => {
    const cmd = ctx.std.cli.command('alias-test-2')
    cmd.alias('at2', { args: ['--save'] })
    expect(cmd['_aliases']['at2']).to.deep.equal({ args: ['--save'] })
    cmd.dispose()
  })

  it('dot-prefixed aliases should not register globally', () => {
    const cmd = ctx.std.cli.command('alias-test-3')
    cmd.alias('.hidden', {})
    expect(ctx.std.cli['_aliases']['.hidden']).toBeUndefined()
    expect(cmd['_aliases']['.hidden']).toBeDefined()
    cmd.dispose()
  })

  it('should clean up aliases on dispose', () => {
    const cmd = ctx.std.cli.command('alias-test-4')
    cmd.alias('at4', {})
    expect(ctx.std.cli['_aliases']['at4']).toBeDefined()
    cmd.dispose()
    expect(ctx.std.cli['_aliases']['at4']).toBeUndefined()
    expect(ctx.std.cli['_aliases']['alias-test-4']).toBeUndefined()
  })
})

describe('Command Execution', () => {
  it('should execute action', async () => {
    const cmd = ctx.std.cli.command('exec-1 <name>')
    cmd.action((argv) => `Hello, ${argv.args[0]}!`)
    const input = new Input.String('exec-1 world')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('Hello, world!')
    cmd.dispose()
  })

  it('should pass options to action', async () => {
    const cmd = ctx.std.cli.command('exec-2 <name>')
    cmd.option('-l, --loud')
    cmd.action((argv) => {
      const name = argv.args[0] as string
      return argv.options['loud'] ? name.toUpperCase() : name
    })
    const input = new Input.String('exec-2 alice --loud')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('ALICE')
    cmd.dispose()
  })

  it('should return help text for empty input', async () => {
    const input = new Input.String('')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.be.a('string')
    expect(result).to.include('Usage:')
  })

  it('should throw string for unknown command', async () => {
    const input = new Input.String('nonexistent')
    try {
      await ctx.std.cli.execute(input)
      expect.fail('should have thrown')
    } catch (err: any) {
      expect(err).to.be.instanceOf(Error)
      expect(err.message).to.include('not found')
    }
  })

  it('should return undefined when no action', async () => {
    const cmd = ctx.std.cli.command('exec-noop')
    const input = new Input.String('exec-noop')
    const result = await ctx.std.cli.execute(input)
    expect(result).toBeUndefined()
    cmd.dispose()
  })

  it('should support async actions', async () => {
    const cmd = ctx.std.cli.command('exec-async')
    cmd.action(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10))
      return 'done'
    })
    const input = new Input.String('exec-async')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('done')
    cmd.dispose()
  })

  it('should support Input.Argv', async () => {
    const cmd = ctx.std.cli.command('exec-argv <val>')
    cmd.action((argv) => argv.args[0] as string)
    const input = new Input.Argv(['exec-argv', 'hello'])
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('hello')
    cmd.dispose()
  })

  it('should preserve greedy text argument via Input.Argv and Input.String with cli-help active', async () => {
    const cmd = ctx.std.cli.command('exec-greedy <msg:text>')
    cmd.action((argv) => argv.args[0] as string)
    expect(
      await ctx.std.cli.execute(new Input.Argv(['exec-greedy', 'hello', 'world', 'again'])),
    ).to.equal('hello world again')
    expect(await ctx.std.cli.execute(new Input.String('exec-greedy hello world again'))).to.equal(
      'hello world again',
    )
    cmd.dispose()
  })

  it('should preserve greedy text option via Input.Argv and Input.String with cli-help active', async () => {
    const cmd = ctx.std.cli.command('exec-greedy-opt')
    cmd.option('-m, --message <msg:text>')
    cmd.action((argv) => argv.options['message'] as string)
    expect(
      await ctx.std.cli.execute(
        new Input.Argv(['exec-greedy-opt', '--message', 'one', 'two', 'three']),
      ),
    ).to.equal('one two three')
    expect(
      await ctx.std.cli.execute(new Input.String('exec-greedy-opt --message one two three')),
    ).to.equal('one two three')
    cmd.dispose()
  })

  it('should format type validation CliSyntaxError in executeArgv without stack trace', async () => {
    const cmd = ctx.std.cli.command('exec-argv-num <count:number>')
    cmd.action((argv) => String(argv.args[0]))
    const origArgv = process.argv
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never)
    try {
      process.argv = ['node', 'cli', 'exec-argv-num', 'not-a-num']
      await ctx.std.cli.executeArgv()
      expect(exitSpy).toHaveBeenCalledWith(1)
      expect(errorSpy).toHaveBeenCalledTimes(1)
      const output = errorSpy.mock.calls[0][0]
      expect(output).to.be.a('string')
      expect(output).to.include('invalid number')
      expect(output).to.include('Usage:')
      expect(output).to.include('--help')
    } finally {
      process.argv = origArgv
      errorSpy.mockRestore()
      exitSpy.mockRestore()
      cmd.dispose()
    }
  })

  it('should print raw error for runtime exceptions thrown inside action handlers', async () => {
    const boom = new Error('runtime boom')
    const cmd = ctx.std.cli.command('exec-argv-crash')
    cmd.action(() => {
      throw boom
    })
    const origArgv = process.argv
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never)
    try {
      process.argv = ['node', 'cli', 'exec-argv-crash']
      await ctx.std.cli.executeArgv()
      expect(exitSpy).toHaveBeenCalledWith(1)
      expect(errorSpy).toHaveBeenCalledWith(boom)
    } finally {
      process.argv = origArgv
      errorSpy.mockRestore()
      exitSpy.mockRestore()
      cmd.dispose()
    }
  })

  it('should pass spread args to action', async () => {
    const cmd = ctx.std.cli.command('exec-spread <a> <b>')
    let received: any[] = []
    cmd.action((argv, ...args) => {
      received = args
    })
    const input = new Input.String('exec-spread foo bar')
    await ctx.std.cli.execute(input)
    expect(received).to.deep.equal(['foo', 'bar'])
    cmd.dispose()
  })
})

describe('Command Dispose', () => {
  it('should remove command and aliases on dispose', () => {
    const cmd = ctx.std.cli.command('dispose-1')
    cmd.alias('d1', {})
    expect(ctx.std.cli['_aliases']['dispose-1']).toBeDefined()
    expect(ctx.std.cli['_aliases']['d1']).toBeDefined()
    cmd.dispose()
    expect(ctx.std.cli['_aliases']['dispose-1']).toBeUndefined()
    expect(ctx.std.cli['_aliases']['d1']).toBeUndefined()
  })
})

describe('Multi-level Command Execution', () => {
  it('should resolve subcommand (foo bar → foo.bar)', async () => {
    const parent = ctx.std.cli.command('ml-parent')
    parent.action(() => 'parent')
    const child = ctx.std.cli.command('ml-parent.sub <val>')
    child.action((argv) => `sub:${argv.args[0]}`)

    const input = new Input.String('ml-parent sub hello')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('sub:hello')

    parent.dispose()
    child.dispose()
  })

  it('should resolve nested subcommand (foo bar baz → foo.bar.baz)', async () => {
    const a = ctx.std.cli.command('ml-a')
    a.action(() => 'a')
    const ab = ctx.std.cli.command('ml-a.b')
    ab.action(() => 'ab')
    const abc = ctx.std.cli.command('ml-a.b.c')
    abc.action(() => 'abc')

    const input = new Input.String('ml-a b c')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('abc')

    a.dispose()
    ab.dispose()
    abc.dispose()
  })

  it('should stop at deepest match and pass remaining as args', async () => {
    const parent = ctx.std.cli.command('ml-stop')
    parent.action(() => 'parent')
    const child = ctx.std.cli.command('ml-stop.child <arg>')
    child.action((argv) => `child:${argv.args[0]}`)

    // "ml-stop child myarg" → "ml-stop.child" with arg "myarg"
    const input = new Input.String('ml-stop child myarg')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('child:myarg')

    parent.dispose()
    child.dispose()
  })

  it('should fall back to parent when subcommand not found', async () => {
    const parent = ctx.std.cli.command('ml-fallback <arg>')
    parent.action((argv) => `parent:${argv.args[0]}`)

    // "ml-fallback notasub" → no "ml-fallback.notasub", so "notasub" is arg to ml-fallback
    const input = new Input.String('ml-fallback notasub')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('parent:notasub')

    parent.dispose()
  })

  it('should handle subcommand with options', async () => {
    const parent = ctx.std.cli.command('ml-opts')
    const child = ctx.std.cli.command('ml-opts.run')
    child.option('-v, --verbose')
    child.action((argv) => (argv.options['verbose'] ? 'verbose' : 'quiet'))

    const input = new Input.String('ml-opts run -v')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('verbose')

    parent.dispose()
    child.dispose()
  })
})

describe('host settle', () => {
  const hostKey = Symbol.for('cordis.spec.host')

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('waits for host.settle() without blocking its own load and executes argv', async () => {
    const spy = vi.spyOn(Cli.prototype, 'executeArgv').mockResolvedValue(undefined)
    const gate = Promise.withResolvers<void>()
    const root = new Context()
    ;(root as any)[hostKey] = { settle: () => gate.promise }

    const fiber = root.use(Cli)
    await fiber
    expect(spy).not.toHaveBeenCalled()

    gate.resolve()
    await vi.waitFor(() => expect(spy).toHaveBeenCalledTimes(1))
    await fiber.dispose()
  })

  it('cancels argv execution if disposed before host.settle() resolves', async () => {
    const spy = vi.spyOn(Cli.prototype, 'executeArgv').mockResolvedValue(undefined)
    const gate = Promise.withResolvers<void>()
    const root = new Context()
    ;(root as any)[hostKey] = { settle: () => gate.promise }

    const fiber = root.use(Cli)
    await fiber
    await fiber.dispose()
    gate.resolve()
    await Promise.resolve()
    await Promise.resolve()

    expect(spy).not.toHaveBeenCalled()
  })

  it('does not execute argv when host has no settle() or settle() rejects', async () => {
    const spy = vi.spyOn(Cli.prototype, 'executeArgv').mockResolvedValue(undefined)
    const root1 = new Context()
    ;(root1 as any)[hostKey] = {}
    const f1 = root1.use(Cli)
    await f1

    const root2 = new Context()
    ;(root2 as any)[hostKey] = { settle: () => Promise.reject(new Error('failed')) }
    const f2 = root2.use(Cli)
    await f2

    await Promise.resolve()
    await Promise.resolve()
    expect(spy).not.toHaveBeenCalled()

    await f1.dispose()
    await f2.dispose()
  })
})

describe('Typo suggestions and token preservation', () => {
  it('should suggest closest top-level command when unknown command is mistyped', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)
    localCtx.std.cli.command('deploy', 'Deploy app')
    localCtx.std.cli.command('build', 'Build app')

    await expect(localCtx.std.cli.execute(new Input.String('deply'))).rejects.toThrow(
      /command "deply" not found\. Did you mean "deploy"\?/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('zzzzzz'))).rejects.toThrow(
      /^command "zzzzzz" not found$/,
    )
    await localCtx.fiber.dispose()
  })

  it('should preserve mistyped subcommand token and suggest closest subcommand', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)
    localCtx.std.cli.command('pkg', 'Package manager')
    localCtx.std.cli.command('pkg.build', 'Build packages')
    localCtx.std.cli.command('pkg.test', 'Test packages')

    await expect(localCtx.std.cli.execute(new Input.String('pkg bulid'))).rejects.toThrow(
      /unknown command "bulid"\. Did you mean "build"\?/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('pkg zzzzzz'))).rejects.toThrow(
      /^unknown command "zzzzzz"$/,
    )
    await localCtx.fiber.dispose()
  })

  it('should preserve mistyped subcommand token and suggest closest command when root command exists', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)
    localCtx.std.cli.command('', 'Root app')
    localCtx.std.cli.command('run', 'Start app')

    await expect(localCtx.std.cli.execute(new Input.String('rnu'))).rejects.toThrow(
      /unknown command "rnu"\. Did you mean "run"\?/,
    )
    await localCtx.fiber.dispose()
  })
})
