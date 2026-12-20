import { beforeAll, describe, expect, it, vi } from 'vitest'
import { Context } from 'cordis'
import { Cli, CliSyntaxError, Input } from '@cordisjs/cli'

const ctx = new Context()

beforeAll(async () => {
  await ctx.use(Cli)
})

describe('cli-help', () => {
  describe('help command', () => {
    it('should register help command', () => {
      expect(ctx.std.cli['_aliases']['help']).toBeDefined()
    })

    it('should list available commands', async () => {
      const cmd = ctx.std.cli.command('help-greet <name>')
      const input = new Input.String('help')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.be.a('string')
      expect(result).to.include('help-greet')
      expect(result).to.include('Commands:')
      cmd.dispose()
    })

    it('should show help for specific command', async () => {
      const cmd = ctx.std.cli.command('help-deploy <target>')
      cmd.option('-f, --force')
      cmd.option('-p, --port <port:number>')
      const input = new Input.String('help help-deploy')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.be.a('string')
      expect(result).to.include('help-deploy')
      expect(result).to.include('<target>')
      expect(result).to.include('-f, --force')
      expect(result).to.include('-p, --port <port:number>')
      cmd.dispose()
    })

    it('should throw CliSyntaxError for unknown command', async () => {
      const input = new Input.String('help nonexistent')
      await expect(ctx.std.cli.execute(input)).rejects.toThrow(CliSyntaxError)
      await expect(ctx.std.cli.execute(new Input.String('help nonexistent'))).rejects.toThrow(
        /command "nonexistent" not found/,
      )
    })

    it('should show usage hint in list', async () => {
      const input = new Input.String('help')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.include('--help')
    })
  })

  describe('-h / --help interception', () => {
    it('should intercept -h and show help', async () => {
      const cmd = ctx.std.cli.command('help-cmd <file>')
      cmd.option('-v, --verbose')
      let actionCalled = false
      cmd.action(() => {
        actionCalled = true
      })

      const input = new Input.String('help-cmd -h')
      const result = await ctx.std.cli.execute(input)
      expect(actionCalled).toBe(false)
      expect(result).to.be.a('string')
      expect(result).to.include('help-cmd')
      expect(result).to.include('<file>')
      cmd.dispose()
    })

    it('should intercept --help and show help', async () => {
      const cmd = ctx.std.cli.command('help-another')
      cmd.action(() => 'normal')

      const input = new Input.String('help-another --help')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.be.a('string')
      expect(result).to.include('help-another')
      cmd.dispose()
    })

    it('should not intercept when -h not passed', async () => {
      const cmd = ctx.std.cli.command('help-normal')
      cmd.action(() => 'normal result')

      const input = new Input.String('help-normal')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.equal('normal result')
      cmd.dispose()
    })

    it('should intercept even with missing required args', async () => {
      const cmd = ctx.std.cli.command('help-strict <a> <b> <c>')
      cmd.action(() => 'should not run')

      const input = new Input.String('help-strict --help')
      const result = await ctx.std.cli.execute(input)
      expect(result).to.include('help-strict')
      expect(result).to.include('<a>')
      cmd.dispose()
    })
  })

  describe('error formatting', () => {
    it('should throw for unknown command', async () => {
      const input = new Input.String('nonexistent')
      try {
        await ctx.std.cli.execute(input)
        expect.fail('should have thrown')
      } catch (err: any) {
        expect(err).to.be.instanceOf(Error)
        expect(err.message).to.include('not found')
      }
    })

    it('should throw for parse error', async () => {
      const cmd = ctx.std.cli.command('err-test')
      const input = new Input.String('err-test --unknown')
      try {
        await ctx.std.cli.execute(input)
        expect.fail('should have thrown')
      } catch (err: any) {
        expect(err).to.be.instanceOf(Error)
        expect(err.message).to.include('unknown')
      }
      cmd.dispose()
    })
  })
})

describe('subcommands', () => {
  it('should list subcommands in command help', async () => {
    const parent = ctx.std.cli.command('pkg', 'Package manager')
    const build = ctx.std.cli.command('pkg.build', 'Build packages')
    const test = ctx.std.cli.command('pkg.test', 'Run tests')

    const input = new Input.String('help pkg')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('[COMMAND]')
    expect(result).to.include('build')
    expect(result).to.include('test')
    expect(result).to.include('Build packages')
    expect(result).to.include('Run tests')

    parent.dispose()
    build.dispose()
    test.dispose()
  })

  it('should print help for nested subcommand via Input.String and Input.Argv', async () => {
    const parent = ctx.std.cli.command('pkg', 'Package manager')
    const build = ctx.std.cli.command('pkg.build <target>', 'Build packages')
    build.option('-w, --watch', 'Watch mode')

    for (const input of [
      new Input.String('help pkg build'),
      new Input.Argv(['help', 'pkg', 'build']),
    ]) {
      const result = await ctx.std.cli.execute(input)
      expect(result).to.include('Build packages')
      expect(result).to.include('pkg build')
      expect(result).to.include('<target>')
      expect(result).to.include('--watch')
    }

    parent.dispose()
    build.dispose()
  })

  it('should throw CliSyntaxError with full path when nested subcommand is not found', async () => {
    const parent = ctx.std.cli.command('pkg', 'Package manager')
    const build = ctx.std.cli.command('pkg.build', 'Build packages')

    for (const input of [
      new Input.String('help pkg missing'),
      new Input.Argv(['help', 'pkg', 'missing']),
    ]) {
      await expect(ctx.std.cli.execute(input)).rejects.toThrow(CliSyntaxError)
    }
    await expect(ctx.std.cli.execute(new Input.String('help pkg missing'))).rejects.toThrow(
      /command "pkg missing" not found/,
    )
    await expect(ctx.std.cli.execute(new Input.String('help pkg bulid'))).rejects.toThrow(
      /command "pkg bulid" not found\. Did you mean "pkg build"\?/,
    )

    parent.dispose()
    build.dispose()
  })

  it('should show description in command list', async () => {
    const cmd = ctx.std.cli.command('described-cmd', 'A very useful command')
    const input = new Input.String('help')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('A very useful command')
    cmd.dispose()
  })

  it('should hide hidden commands by default', async () => {
    const visible = ctx.std.cli.command('visible-cmd', 'Visible')
    const hidden = ctx.std.cli.command('hidden-cmd', 'Hidden', { hidden: true })

    const input1 = new Input.String('help')
    const result1 = await ctx.std.cli.execute(input1)
    expect(result1).to.include('visible-cmd')
    expect(result1).to.not.include('hidden-cmd')

    visible.dispose()
    hidden.dispose()
  })

  it('should show hidden commands with -H', async () => {
    const visible = ctx.std.cli.command('vis2', 'Visible')
    const hidden = ctx.std.cli.command('hid2', 'Hidden', { hidden: true })

    const input = new Input.String('help -H')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('vis2')
    expect(result).to.include('hid2')

    visible.dispose()
    hidden.dispose()
  })
})

describe('hidden options', () => {
  it('should hide hidden options by default', async () => {
    const cmd = ctx.std.cli.command('opt-vis', 'Test')
    cmd.option('-v, --verbose')
    cmd.option('--internal', { hidden: true })

    const input = new Input.String('help opt-vis')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('--verbose')
    expect(result).to.not.include('--internal')

    cmd.dispose()
  })

  it('should show hidden options with -H', async () => {
    const cmd = ctx.std.cli.command('opt-vis2', 'Test')
    cmd.option('-v, --verbose')
    cmd.option('--internal', { hidden: true })

    const input = new Input.String('help -H opt-vis2')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('--verbose')
    expect(result).to.include('--internal')

    cmd.dispose()
  })
})

describe('root command', () => {
  it('should show help when no input and root has subcommands', async () => {
    const root = ctx.std.cli.command('', 'My application')
    root.option('-v, --version', 'Show version')
    root.action(({ options }) => {
      if ((options as any).version) return 'v1.0.0'
    })
    const sub = ctx.std.cli.command('run', 'Run the app')

    // empty input → should show root help
    const input = new Input.String('')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('run')
    expect(result).to.include('Commands:')

    root.dispose()
    sub.dispose()
  })

  it('should handle -v on root command', async () => {
    const root = ctx.std.cli.command('')
    root.option('-v, --version', 'Show version')
    root.action(({ options }) => {
      if ((options as any).version) return 'v1.0.0'
    })
    const sub = ctx.std.cli.command('run', 'Run the app')

    const input = new Input.String('-v')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('v1.0.0')

    root.dispose()
    sub.dispose()
  })

  it('should resolve subcommands without prefix', async () => {
    const root = ctx.std.cli.command('')
    const sub = ctx.std.cli.command('mocha', 'Run tests')
    sub.action(() => 'mocha ran!')

    const input = new Input.String('mocha')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('mocha ran!')

    root.dispose()
    sub.dispose()
  })

  it('should show --help for root', async () => {
    const root = ctx.std.cli.command('', 'My CLI tool')
    root.option('-v, --version', 'Show version')
    const sub = ctx.std.cli.command('build', 'Build project')

    const input = new Input.String('--help')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.include('My CLI tool')
    expect(result).to.include('build')
    expect(result).to.include('--version')

    root.dispose()
    sub.dispose()
  })
})

describe('no such command for subcommand-bearing commands', () => {
  it('should report no such command instead of too many arguments', async () => {
    const parent = ctx.std.cli.command('tool', 'A tool')
    const sub = ctx.std.cli.command('tool.build', 'Build')

    const input = new Input.String('tool aaa')
    try {
      await ctx.std.cli.execute(input)
      expect.fail('should have thrown')
    } catch (err: any) {
      expect(err).to.be.instanceOf(Error)
      expect(err.message).to.include('unknown command')
    }

    parent.dispose()
    sub.dispose()
  })

  it('should still allow options on parent command', async () => {
    const parent = ctx.std.cli.command('tool2', 'A tool')
    parent.option('-v, --verbose')
    parent.action(({ options }) => {
      if ((options as any).verbose) return 'verbose mode'
    })
    const sub = ctx.std.cli.command('tool2.build', 'Build')

    const input = new Input.String('tool2 --verbose')
    const result = await ctx.std.cli.execute(input)
    expect(result).to.equal('verbose mode')

    parent.dispose()
    sub.dispose()
  })

  it('should report too many arguments for commands without subcommands', async () => {
    const cmd = ctx.std.cli.command('nosubcmd', 'No subs')
    cmd.action(() => 'ok')

    const input = new Input.String('nosubcmd extra')
    try {
      await ctx.std.cli.execute(input)
      expect.fail('should have thrown')
    } catch (err: any) {
      expect(err).to.be.instanceOf(Error)
      expect(err.message).to.include('too many arguments')
    }

    cmd.dispose()
  })
})

// oxlint-disable-next-line eslint/no-control-regex
const stripAnsi = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, '')

describe('help formatter regressions', () => {
  it('should align two-column padding for command lists, options, and subcommands', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)

    const shortCmd = localCtx.std.cli.command('go', 'Short command')
    const longCmd = localCtx.std.cli.command('very-long-command', 'Long command')
    longCmd.option('-a', 'Short option')
    longCmd.option('--very-long-option <val>', 'Long option')
    longCmd.option('--no-desc')
    localCtx.std.cli.command('very-long-command.a', 'Short sub')
    localCtx.std.cli.command('very-long-command.longer-sub', 'Long sub')

    const listResult = stripAnsi((await localCtx.std.cli.execute(new Input.String('help'))) || '')
    const listLines = listResult.split('\n')
    const goLine = listLines.find((line) => line.includes('Short command'))!
    const longLine = listLines.find((line) => line.includes('Long command'))!
    expect(goLine).to.equal('  go                   Short command')
    expect(longLine).to.equal('  very-long-command    Long command')
    expect(goLine.indexOf('Short command')).to.equal(longLine.indexOf('Long command'))

    const cmdHelp = stripAnsi(
      (await localCtx.std.cli.execute(new Input.String('help very-long-command'))) || '',
    )
    const cmdLines = cmdHelp.split('\n')
    const shortOptLine = cmdLines.find((line) => line.includes('Short option'))!
    const longOptLine = cmdLines.find((line) => line.includes('Long option'))!
    const noDescOptLine = cmdLines.find((line) => line.includes('--no-desc'))!
    expect(shortOptLine).to.equal('  -a                          Short option')
    expect(longOptLine).to.equal('  --very-long-option <val>    Long option')
    expect(shortOptLine.indexOf('Short option')).to.equal(longOptLine.indexOf('Long option'))
    expect(noDescOptLine).to.equal('  --no-desc')

    const shortSubLine = cmdLines.find((line) => line.includes('Short sub'))!
    const longSubLine = cmdLines.find((line) => line.includes('Long sub'))!
    expect(shortSubLine).to.equal('  a             Short sub')
    expect(longSubLine).to.equal('  longer-sub    Long sub')
    expect(shortSubLine.indexOf('Short sub')).to.equal(longSubLine.indexOf('Long sub'))

    shortCmd.dispose()
    longCmd.dispose()
  })

  it('should omit empty displayName in cli/error usage line to match showCommandHelp', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)

    const root = localCtx.std.cli.command('', 'Root app')
    root.option('-v, --version', 'Show version')
    localCtx.std.cli.command('build', 'Build project')

    const errorOutput = localCtx.cascade('cli/error', '', () => 'Error: unknown option')
    const helpOutput = (await localCtx.std.cli.execute(new Input.String('--help'))) || ''

    const errorUsageLine = errorOutput
      .split('\n')
      .find((line) => stripAnsi(line).startsWith('Usage:'))!
    const helpUsageLine = helpOutput
      .split('\n')
      .find((line) => stripAnsi(line).startsWith('Usage:'))!

    expect(stripAnsi(errorUsageLine)).to.equal('Usage: [OPTIONS] [COMMAND]')
    expect(errorUsageLine).to.equal(helpUsageLine)
  })

  it('should include root command in showCommandList but exclude it from getSubcommands', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)

    localCtx.std.cli.command('', 'Root description')
    localCtx.std.cli.command('run', 'Run task')

    const listOutput = stripAnsi((await localCtx.std.cli.execute(new Input.String('help'))) || '')
    const listCommandsSection = listOutput.slice(listOutput.indexOf('Commands:'))
    expect(listCommandsSection).to.include('Root description')
    expect(listCommandsSection).to.include('run')

    const rootHelpOutput = stripAnsi(
      (await localCtx.std.cli.execute(new Input.String('--help'))) || '',
    )
    const rootCommandsSection = rootHelpOutput.slice(rootHelpOutput.indexOf('Commands:'))
    expect(rootHelpOutput).to.include('Root description')
    expect(rootCommandsSection).to.not.include('Root description')
    expect(rootCommandsSection).to.include('run')
  })

  it('should include -h, --help, option defaults, and parameter types in showCommandHelp', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)

    const cmd = localCtx.std.cli.command('serve <host> <port:posint>', 'Start server')
    cmd.option('-p, --port <port>', 'Port number', { type: 'number', default: 3000 })
    cmd.option('--log-level <level>', 'Log verbosity', {
      type: ['error', 'warn', 'info', 'debug'] as const,
      default: 'info',
    })
    cmd.option('-w, --watch', 'Watch files', { default: false })

    const output = stripAnsi(
      (await localCtx.std.cli.execute(new Input.String('serve --help'))) || '',
    )
    expect(output).to.include('<host>')
    expect(output).to.include('<port:posint>')
    expect(output).to.include('-p, --port <port:number>')
    expect(output).to.include('(default: 3000)')
    expect(output).to.include('--log-level <level:error|warn|info|debug>')
    expect(output).to.include('(default: "info")')
    expect(output).to.include('(default: false)')
    expect(output).to.include('-h, --help')
    expect(output).to.include('Show help')

    await localCtx.fiber.dispose()
  })

  it('should throw CliSyntaxError and exit 1 on unknown help target via help and --help', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)
    localCtx.std.cli.command('run', 'Run app')

    await expect(localCtx.std.cli.execute(new Input.String('rnu --help'))).rejects.toThrow(
      /command "rnu" not found\. Did you mean "run"\?/,
    )

    const origArgv = process.argv
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never)
    try {
      for (const argv of [
        ['node', 'cli', 'help', 'nonexistent'],
        ['node', 'cli', 'nonexistent', '--help'],
      ]) {
        errorSpy.mockClear()
        logSpy.mockClear()
        exitSpy.mockClear()
        process.argv = argv
        await localCtx.std.cli.executeArgv()
        expect(logSpy).not.toHaveBeenCalled()
        expect(errorSpy).toHaveBeenCalledTimes(1)
        expect(String(errorSpy.mock.calls[0][0])).to.include('command "nonexistent" not found')
        expect(exitSpy).toHaveBeenCalledWith(1)
      }
    } finally {
      process.argv = origArgv
      errorSpy.mockRestore()
      logSpy.mockRestore()
      exitSpy.mockRestore()
      await localCtx.fiber.dispose()
    }
  })

  it('should suggest secondary aliases on help typos while listing only primary command rows', async () => {
    const localCtx = new Context()
    await localCtx.use(Cli)

    const deploy = localCtx.std.cli.command('deploy', 'Deploy app')
    deploy.alias('publish', {})
    deploy.alias('.secret', {})

    localCtx.std.cli.command('pkg', 'Package manager')
    const build = localCtx.std.cli.command('pkg.build', 'Build packages')
    build.alias('pkg.compile', {})
    build.alias('.internal', {})

    // Top-level help listing shows only one primary row per command and excludes secondary & dot-prefixed aliases
    const topList = stripAnsi((await localCtx.std.cli.execute(new Input.String('help'))) || '')
    const topCommandsSection = topList.slice(topList.indexOf('Commands:'))
    expect(topCommandsSection).to.include('deploy')
    expect(topCommandsSection).to.not.include('publish')
    expect(topCommandsSection).to.not.include('.secret')
    expect(topCommandsSection.match(/Deploy app/g)).to.have.lengthOf(1)

    // Subcommand help listing shows only one primary row per subcommand and excludes secondary & dot-prefixed aliases
    const pkgHelp = stripAnsi((await localCtx.std.cli.execute(new Input.String('help pkg'))) || '')
    const pkgCommandsSection = pkgHelp.slice(pkgHelp.indexOf('Commands:'))
    expect(pkgCommandsSection).to.include('build')
    expect(pkgCommandsSection).to.not.include('compile')
    expect(pkgCommandsSection).to.not.include('.internal')
    expect(pkgCommandsSection.match(/Build packages/g)).to.have.lengthOf(1)

    // Help typo errors suggest secondary aliases for both top-level and nested subcommands
    await expect(localCtx.std.cli.execute(new Input.String('help publis'))).rejects.toThrow(
      /command "publis" not found\. Did you mean "publish"\?/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('publis --help'))).rejects.toThrow(
      /command "publis" not found\. Did you mean "publish"\?/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('help pkg compil'))).rejects.toThrow(
      /command "pkg compil" not found\. Did you mean "pkg compile"\?/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('pkg compil --help'))).rejects.toThrow(
      /command "pkg compil" not found\. Did you mean "pkg compile"\?/,
    )

    // Dot-prefixed aliases remain excluded from typo suggestions
    await expect(localCtx.std.cli.execute(new Input.String('help .secrt'))).rejects.toThrow(
      /^command "\.secrt" not found$/,
    )
    await expect(localCtx.std.cli.execute(new Input.String('help pkg .internl'))).rejects.toThrow(
      /^command "pkg \.internl" not found$/,
    )

    await localCtx.fiber.dispose()
  })
})
