import { describe, expect, it } from 'vitest'
import { dump, harness, parse } from './utils.ts'

describe('Include parse', () => {
  const { setup } = harness()

  // a 1.1 directive would read these as `true`, 511, 5 and a merge
  it('resolves scalars by the core schema whatever version the file declares', async () => {
    const app = await setup(
      'tmp-parse-scalars.yml',
      [
        '%YAML 1.1',
        '---',
        '- id: a',
        '  name: ./config-component',
        '  config:',
        '    tag: a',
        '    value: [yes, 0777, 0b101]',
        '    <<: { merged: true }',
        '',
      ].join('\n'),
    )

    const config = app.config('a')
    expect(config.value).toEqual(['yes', 777, '0b101'])
    expect(config['<<']).toEqual({ merged: true })
  }, 10000)

  it('writes expressions back with their tag', async () => {
    const app = await setup(
      'tmp-parse-expr.yml',
      '- id: a\n  name: ./config-component\n  config:\n    tag: a\n    value: !!js "\'#\' + 1"\n',
    )
    expect(app.config('a').value).toBe('#1')

    app.update('a', { config: { tag: 'a', value: { __jsExpr: "'#' + 2" } } })
    await app.include()['flush']()
    const text = await app.text()
    expect(text).toContain(`    value: !!js "'#' + 2"\n`)

    // force a re-read of what was written
    await app.write(text + '# touched\n')
    await app.settle()
    expect(app.config('a').value).toBe('#2')
  }, 10000)

  it('round-trips raw sequences, raw maps, and their aliased anchors', () => {
    const source = [
      'seq: &seq !!raw',
      '  - 1',
      '  - nested: true',
      'seqAlias: *seq',
      'map: &map !!raw',
      '  a: 1',
      '  b: [2, 3]',
      'mapAlias: *map',
      '',
    ].join('\n')

    const parsed = parse(source)
    expect(parsed.seq).toEqual({ __rawValue: [1, { nested: true }] })
    expect(parsed.seqAlias).toBe(parsed.seq)
    expect(parsed.map).toEqual({ __rawValue: { a: 1, b: [2, 3] } })
    expect(parsed.mapAlias).toBe(parsed.map)

    const dumped = dump({
      seq: parsed.seq,
      map: parsed.map,
      empty: { __rawValue: null },
    })
    expect(dumped).toContain('seq: !!raw')
    expect(dumped).toContain('map: !!raw')
    expect(dumped).toContain('empty: !!raw null')
    expect(parse(dumped)).toEqual({
      seq: { __rawValue: [1, { nested: true }] },
      map: { __rawValue: { a: 1, b: [2, 3] } },
      empty: { __rawValue: 'null' },
    })
  })
})
