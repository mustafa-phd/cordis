/** RFC 9110 hop-by-hop header names that apply only to a single transport-level connection. */
export const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/**
 * Build a fresh set of lowercase blocked header names from `HOP_BY_HOP_HEADERS`,
 * optional `extra` header names, and any header tokens listed in the `Connection` header.
 */
export function getBlockedHeaders(headers: Headers, extra?: Iterable<string>): Set<string> {
  const blocked = new Set(HOP_BY_HOP_HEADERS)
  if (extra) {
    for (const name of extra) {
      blocked.add(name.toLowerCase())
    }
  }
  for (const field of headers.get('connection')?.split(',') ?? []) {
    const normalized = field
      .replace(/[\r\n]+/g, '')
      .trim()
      .toLowerCase()
    if (normalized) blocked.add(normalized)
  }
  return blocked
}
