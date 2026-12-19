#!/usr/bin/env node

import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Include from '@cordisjs/include'
import { Spec } from '@cordisjs/spec'

function isNotFoundError(error) {
  const seen = new Set()
  let current = error
  while (current && typeof current === 'object' && !seen.has(current)) {
    seen.add(current)
    if (
      current.code === 'ENOENT' ||
      current.code === 'NotFound' ||
      (typeof current.message === 'string' &&
        /config file not found|\bENOENT\b/i.test(current.message))
    ) {
      return true
    }
    current = current.cause
  }
  return false
}

const ctx = new Context()
const configPath = process.argv[2] || './cordis.yml'

try {
  await ctx.use(Fs)
  await ctx.use(NodeFs)
  const fiber = await ctx.use(Include, {
    path: configPath,
  })
  await fiber.ctx[Spec.hostKey].settle()
} catch (error) {
  if (isNotFoundError(error)) {
    // eslint-disable-next-line no-console
    console.error(`Error: Configuration file "${configPath}" was not found.`)
    // eslint-disable-next-line no-console
    console.error(
      'Hint: Create a ./cordis.yml file in the current directory or pass a config path (e.g. `cordis ./path/to/cordis.yml`).',
    )
  } else {
    // eslint-disable-next-line no-console
    console.error(error instanceof Error ? error.stack || error.message : String(error))
    if (error instanceof AggregateError && Array.isArray(error.errors)) {
      for (const item of error.errors) {
        // eslint-disable-next-line no-console
        console.error(item instanceof Error ? item.stack || item.message : String(item))
      }
    }
  }
  process.exitCode = 1
}
