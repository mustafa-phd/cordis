import type { Command } from './command.ts'
import type { Cli } from './index.ts'

export interface SubcommandEntry {
  command: Command
  name: string
}

export interface ListSubcommandsOptions {
  showHidden?: boolean
  includeRoot?: boolean
}

function matchDirectChild(
  alias: string,
  parentName: string,
  prefix: string,
  includeRoot: boolean,
): string | undefined {
  if (alias.startsWith('.')) return undefined
  if (parentName === '') {
    if (!alias) return includeRoot ? '' : undefined
    return alias.includes('.') ? undefined : alias
  }
  if (!alias.startsWith(prefix)) return undefined
  const rest = alias.slice(prefix.length)
  return rest && !rest.includes('.') ? rest : undefined
}

export function listSubcommands(
  cli: Cli,
  parentName: string,
  options: ListSubcommandsOptions = {},
): SubcommandEntry[] {
  const { showHidden = false, includeRoot = false } = options
  const prefix = parentName ? parentName + '.' : ''
  const commands: SubcommandEntry[] = []

  for (const command of cli['_commands']) {
    if (!showHidden && command.config.hidden) continue
    const primary = Object.keys(command['_aliases'])[0]
    if (primary === undefined) continue
    if (matchDirectChild(primary, parentName, prefix, includeRoot) === undefined) continue
    commands.push({ command, name: primary })
  }

  return commands.sort((a, b) => a.name.localeCompare(b.name))
}

export function getSubcommandNames(cli: Cli, parentName: string, showHidden = false): string[] {
  const prefix = parentName ? parentName + '.' : ''
  const names = new Set<string>()

  for (const command of cli['_commands']) {
    if (!showHidden && command.config.hidden) continue
    for (const alias of Object.keys(command['_aliases'])) {
      const child = matchDirectChild(alias, parentName, prefix, false)
      if (child !== undefined) names.add(child)
    }
  }

  return [...names]
}
