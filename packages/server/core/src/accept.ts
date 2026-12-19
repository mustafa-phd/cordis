const simpleMediaTypeRegExp = /^\s*([^\s/;]+)\/([^;\s]+)\s*(?:;(.*))?$/

const extensionMimeTypes: Record<string, string> = {
  avif: 'image/avif',
  bin: 'application/octet-stream',
  css: 'text/css',
  csv: 'text/csv',
  'event-stream': 'text/event-stream',
  form: 'application/x-www-form-urlencoded',
  gif: 'image/gif',
  gz: 'application/gzip',
  htm: 'text/html',
  html: 'text/html',
  ico: 'image/vnd.microsoft.icon',
  jpeg: 'image/jpeg',
  jpg: 'image/jpeg',
  js: 'text/javascript',
  json: 'application/json',
  jsonld: 'application/ld+json',
  md: 'text/markdown',
  mjs: 'text/javascript',
  mp3: 'audio/mpeg',
  mp4: 'video/mp4',
  multipart: 'multipart/form-data',
  'octet-stream': 'application/octet-stream',
  ogg: 'audio/ogg',
  otf: 'font/otf',
  pdf: 'application/pdf',
  png: 'image/png',
  sse: 'text/event-stream',
  svg: 'image/svg+xml',
  tar: 'application/x-tar',
  text: 'text/plain',
  ttf: 'font/ttf',
  txt: 'text/plain',
  urlencoded: 'application/x-www-form-urlencoded',
  wasm: 'application/wasm',
  wav: 'audio/wav',
  webm: 'video/webm',
  webp: 'image/webp',
  woff: 'font/woff',
  woff2: 'font/woff2',
  xhtml: 'application/xhtml+xml',
  xml: 'application/xml',
  yaml: 'text/yaml',
  yml: 'text/yaml',
  zip: 'application/zip',
}

interface MediaSpec {
  type: string
  subtype: string
  params: Record<string, string>
  q: number
  i: number
}

interface Priority {
  i: number
  o: number
  q: number
  s: number
}

function quoteCount(str: string) {
  let count = 0
  let index = 0
  while ((index = str.indexOf('"', index)) !== -1) {
    count++
    index++
  }
  return count
}

function splitMediaTypes(accept: string) {
  const parts = accept.split(',')
  let j = 0
  for (let i = 1; i < parts.length; i++) {
    if (quoteCount(parts[j]) % 2 === 0) {
      parts[++j] = parts[i]
    } else {
      parts[j] += ',' + parts[i]
    }
  }
  parts.length = j + 1
  return parts
}

function splitParameters(str: string) {
  const parts = str.split(';')
  let j = 0
  for (let i = 1; i < parts.length; i++) {
    if (quoteCount(parts[j]) % 2 === 0) {
      parts[++j] = parts[i]
    } else {
      parts[j] += ';' + parts[i]
    }
  }
  parts.length = j + 1
  for (let i = 0; i < parts.length; i++) {
    parts[i] = parts[i].trim()
  }
  return parts
}

function splitKeyValuePair(str: string): [string, string | undefined] {
  const index = str.indexOf('=')
  if (index === -1) return [str, undefined]
  return [str.slice(0, index), str.slice(index + 1)]
}

function parseMediaType(str: string, i: number): MediaSpec | null {
  const match = simpleMediaTypeRegExp.exec(str)
  if (!match) return null

  const params: Record<string, string> = Object.create(null)
  let q = 1
  const type = match[1]
  const subtype = match[2]

  if (match[3]) {
    const kvps = splitParameters(match[3]).map(splitKeyValuePair)
    for (const [rawKey, val] of kvps) {
      const key = rawKey.toLowerCase()
      const value = val && val[0] === '"' && val[val.length - 1] === '"' ? val.slice(1, -1) : val
      if (key === 'q') {
        q = value !== undefined ? parseFloat(value) : NaN
        break
      }
      if (value !== undefined) {
        params[key] = value
      }
    }
  }

  return { type, subtype, params, q, i }
}

function parseAccept(accept: string) {
  const parts = splitMediaTypes(accept)
  const result: MediaSpec[] = []
  for (let i = 0; i < parts.length; i++) {
    const mediaType = parseMediaType(parts[i].trim(), i)
    if (mediaType) result.push(mediaType)
  }
  return result
}

function specify(type: string, spec: MediaSpec, index: number): Priority | null {
  const p = parseMediaType(type, 0)
  if (!p) return null

  let s = 0
  if (spec.type.toLowerCase() === p.type.toLowerCase()) {
    s |= 4
  } else if (spec.type !== '*') {
    return null
  }

  if (spec.subtype.toLowerCase() === p.subtype.toLowerCase()) {
    s |= 2
  } else if (spec.subtype !== '*') {
    return null
  }

  const keys = Object.keys(spec.params)
  if (keys.length > 0) {
    if (
      keys.every(
        (k) =>
          spec.params[k] === '*' ||
          (spec.params[k] || '').toLowerCase() === (p.params[k] || '').toLowerCase(),
      )
    ) {
      s |= 1
    } else {
      return null
    }
  }

  return { i: index, o: spec.i, q: spec.q, s }
}

function getMediaTypePriority(type: string, accepted: MediaSpec[], index: number): Priority {
  let priority: Priority = { o: -1, q: 0, s: 0, i: index }
  for (const spec of accepted) {
    const matched = specify(type, spec, index)
    if (
      matched &&
      (priority.s - matched.s || priority.q - matched.q || priority.o - matched.o) < 0
    ) {
      priority = matched
    }
  }
  return priority
}

function compareSpecs(
  a: { q: number; s?: number; o?: number; i: number },
  b: { q: number; s?: number; o?: number; i: number },
) {
  return b.q - a.q || (b.s ?? 0) - (a.s ?? 0) || (a.o ?? 0) - (b.o ?? 0) || a.i - b.i || 0
}

function extToMime(type: string): string | false {
  if (type.includes('/')) return type
  const ext = type.replace(/^\./, '').toLowerCase()
  return extensionMimeTypes[ext] ?? false
}

function preferredMediaTypes(accept: string | null, provided?: string[]) {
  const accepts = parseAccept(accept === null ? '*/*' : accept)

  if (!provided) {
    return accepts
      .filter((spec) => spec.q > 0)
      .sort(compareSpecs)
      .map((spec) => `${spec.type}/${spec.subtype}`)
  }

  const priorities = provided.map((type, index) => getMediaTypePriority(type, accepts, index))
  return priorities
    .filter((priority) => priority.q > 0)
    .sort(compareSpecs)
    .map((priority) => provided[priority.i])
}

export function negotiateAccept(headers: Headers): string[]
export function negotiateAccept(headers: Headers, types: readonly string[]): string | false
export function negotiateAccept(
  headers: Headers,
  types?: readonly string[],
): string[] | string | false {
  const accept = headers.get('accept')

  if (!types || types.length === 0) {
    return preferredMediaTypes(accept)
  }

  if (!accept) {
    return types[0]
  }

  const mimes = types.map(extToMime)
  const validMimes = mimes.filter((mime): mime is string => typeof mime === 'string')
  const matched = preferredMediaTypes(accept, validMimes)[0]
  return matched ? types[mimes.indexOf(matched)] : false
}
