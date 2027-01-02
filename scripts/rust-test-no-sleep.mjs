import fs from 'node:fs'
import path from 'node:path'

const collectRsFiles = (dir, out) => {
  if (!fs.existsSync(dir)) return
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      collectRsFiles(fullPath, out)
    } else if (entry.isFile() && entry.name.endsWith('.rs')) {
      out.push(fullPath.split(path.sep).join('/'))
    }
  }
}

const collectDefaultTestFiles = () => {
  const files = []
  collectRsFiles('tests', files)
  const cratesDir = 'crates'
  if (fs.existsSync(cratesDir)) {
    for (const entry of fs.readdirSync(cratesDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue
      collectRsFiles(path.join(cratesDir, entry.name, 'tests'), files)
    }
  }
  return [...new Set(files)].sort()
}

const collectArgFiles = (args) => {
  const out = []
  for (const target of args) {
    if (!fs.existsSync(target)) continue
    const st = fs.statSync(target)
    if (st.isDirectory()) {
      collectRsFiles(target, out)
    } else if (st.isFile()) {
      out.push(target.split(path.sep).join('/'))
    }
  }
  return [...new Set(out)].sort()
}

const rawArgs = process.argv.slice(2)
const cliArgs = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs
const files = cliArgs.length ? collectArgFiles(cliArgs) : collectDefaultTestFiles()

const Q = "'"
const stripRust = (src) => {
  let out = ''
  let i = 0
  while (i < src.length) {
    const c = src[i]
    const n = src[i + 1]
    if (c === '/' && n === '/') {
      while (i < src.length && src[i] !== '\n') {
        out += ' '
        i++
      }
    } else if (c === '/' && n === '*') {
      let depth = 1
      out += '  '
      i += 2
      while (i < src.length && depth > 0) {
        if (src[i] === '/' && src[i + 1] === '*') {
          depth++
          out += '  '
          i += 2
        } else if (src[i] === '*' && src[i + 1] === '/') {
          depth--
          out += '  '
          i += 2
        } else {
          out += src[i] === '\n' ? '\n' : ' '
          i++
        }
      }
    } else if ((c === 'r' || c === 'b' || c === 'c') && (i === 0 || !/\w/.test(src[i - 1]))) {
      let k = c === 'r' ? i + 1 : src[i + 1] === 'r' ? i + 2 : -1
      if (k !== -1) {
        let hashes = 0
        while (src[k] === '#') {
          hashes++
          k++
        }
        if (src[k] === '"') {
          const end = '"' + '#'.repeat(hashes)
          out += ' '.repeat(k - i + 1)
          i = k + 1
          while (i < src.length && !src.startsWith(end, i)) {
            out += src[i] === '\n' ? '\n' : ' '
            i++
          }
          if (i < src.length) {
            out += ' '.repeat(end.length)
            i += end.length
          }
          continue
        }
      }
      out += c
      i++
    } else if (c === '"') {
      out += ' '
      i++
      while (i < src.length && src[i] !== '"') {
        if (src[i] === '\\' && i + 1 < src.length) {
          out += src[i + 1] === '\n' ? ' \n' : '  '
          i += 2
        } else {
          out += src[i] === '\n' ? '\n' : ' '
          i++
        }
      }
      if (i < src.length) {
        out += ' '
        i++
      }
    } else if (c === Q) {
      if (n === '\\') {
        const end = src.indexOf(Q, i + 3)
        const nl = src.indexOf('\n', i)
        if (end !== -1 && (nl === -1 || end < nl)) {
          out += ' '.repeat(end - i + 1)
          i = end + 1
          continue
        }
      } else if (n && n !== '\n' && src[i + 2] === Q) {
        out += '   '
        i += 3
        continue
      }
      out += c
      i++
    } else {
      out += c
      i++
    }
  }
  return out
}

const bad = []
const badSkips = []
for (const file of files) {
  const raw = fs.readFileSync(file, 'utf8')
  const rawLines = raw.split(/\r?\n/)
  const codeLines = stripRust(raw).split(/\r?\n/)
  let braceDepth = 0
  let pendingPaused = false
  let pendingDepth = -1
  let pausedDepth = -1
  let attr = ''
  let attrDepth = 0
  for (let idx = 0; idx < codeLines.length; idx++) {
    const line = codeLines[idx]
    const rawLine = rawLines[idx]
    let pausedOnLine = pausedDepth !== -1
    for (let j = 0; j < line.length; j++) {
      const ch = line[j]
      if (attrDepth > 0) {
        attr += ch
        if (ch === '[') {
          attrDepth++
        } else if (ch === ']') {
          attrDepth--
          if (attrDepth === 0) {
            if (/^#\[\s*(?:::)?tokio::test\b/.test(attr)) {
              pendingPaused = /\bstart_paused\s*=\s*true\b/.test(attr)
              pendingDepth = braceDepth
            } else if (/^#\[\s*(?:core::prelude::v1::)?test\b/.test(attr)) {
              pendingPaused = false
            }
            attr = ''
          }
        }
        continue
      }
      if (ch === '#' && line[j + 1] === '[') {
        attr = '#['
        attrDepth = 1
        j++
      } else if (ch === '{') {
        if (pendingPaused && braceDepth === pendingDepth) {
          pausedDepth = braceDepth
          pausedOnLine = true
          pendingPaused = false
        }
        braceDepth++
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1)
        if (pausedDepth !== -1 && braceDepth <= pausedDepth) pausedDepth = -1
      }
    }
    if (/(?<![\w.])sleep\s*\(/.test(line) && !/\bfn\s+sleep\s*\(/.test(line)) {
      const isNonTokioSleep =
        /\bthread::sleep\s*\(/.test(line) ||
        (/(?:\w+::)+sleep\s*\(/.test(line) &&
          !/(?:^|[^\w:])(?:tokio::)?time::sleep\s*\(/.test(line))
      if (isNonTokioSleep || !pausedOnLine) {
        bad.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
      }
    }
    if (/(?<![\w.])park_timeout\s*\(/.test(line) && !/\bfn\s+park_timeout\s*\(/.test(line)) {
      bad.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
    }
    if (/\.wait_timeout\s*\(/.test(line)) {
      bad.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
    }
    if (/\bnever_rx\.recv_timeout\s*\(/.test(line) || /\blet\s+\(\s*_\w*\s*,\s*(\w+)\s*\)\s*=\s*(?:std::sync::)?mpsc::channel/.test(line)) {
      const m = line.match(/\blet\s+\(\s*_\w*\s*,\s*(\w+)\s*\)\s*=\s*(?:std::sync::)?mpsc::channel/)
      const nextCode = (codeLines[idx + 1] ?? '') + ' ' + (codeLines[idx + 2] ?? '')
      if (!m || new RegExp(`\\b${m[1]}\\.recv_timeout\\s*\\(`).test(nextCode)) {
        bad.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
      }
    }
    const hasInterval =
      /(?:tokio::)?time::interval\s*\(/.test(line) ||
      (/(?<![\w.])interval_at\s*\(/.test(line) && !/\bfn\s+interval_at\s*\(/.test(line))
    const hasSleepUntil =
      /(?<![\w.])sleep_until\s*\(/.test(line) && !/\bfn\s+sleep_until\s*\(/.test(line)
    if ((hasInterval || hasSleepUntil) && !pausedOnLine) {
      bad.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
    }
    if (/\b(?:e?println!)\s*\([^)]*\bskip(?:ping|ped)?\b/i.test(rawLine)) {
      const nextCode = (codeLines[idx + 1] ?? '') + ' ' + (codeLines[idx + 2] ?? '')
      if (/\breturn\s*;/.test(line) || /\breturn\s*;/.test(nextCode)) {
        badSkips.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
      }
    }
    if (/^\s*return\s*;\s*$/.test(line) && idx > 0) {
      const prevRaw = `${rawLines[idx - 2] ?? ''}\n${rawLines[idx - 1] ?? ''}`
      if (
        (/\/\/.*\b(?:skip(?:ping|ped)?|exit early|bypass(?:es)?\b.*\broot)\b/i.test(prevRaw) &&
          !/run_unprivileged_self_test|CORDIS_.*_DROPPED_UID/.test(prevRaw)) ||
        /\bif\s+!\s*Command::new\s*\(/.test(prevRaw)
      ) {
        badSkips.push(`${file}:${idx + 1}: ${rawLine.trim()}`)
      }
    }
  }
}

if (bad.length) {
  console.error(
    'Wall-clock sleep/interval/park_timeout found in Rust tests (use #[tokio::test(start_paused = true)] or synchronization primitives instead):',
  )
  for (const hit of bad) console.error(`  ${hit}`)
  process.exit(1)
}
if (badSkips.length) {
  console.error(
    'Silent early-return test skip found in Rust tests (fail closed or drop privileges via subprocess instead):',
  )
  for (const hit of badSkips) console.error(`  ${hit}`)
  process.exit(1)
}
