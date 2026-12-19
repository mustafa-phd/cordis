/**
 * Compute optimal string alignment (restricted Damerau-Levenshtein) distance
 * between two strings so single-character transpositions (e.g. `rnu` -> `run`)
 * count as edit distance 1.
 */
export function editDistance(a: string, b: string): number {
  const m = a.length
  const n = b.length
  if (m === 0) return n
  if (n === 0) return m

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0))
  for (let i = 0; i <= m; i++) dp[i][0] = i
  for (let j = 0; j <= n; j++) dp[0][j] = j

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      let best = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, dp[i - 2][j - 2] + 1)
      }
      dp[i][j] = best
    }
  }
  return dp[m][n]
}

/**
 * Find the closest candidate to `input` using edit distance, or `undefined`
 * if no candidate is sufficiently close.
 */
export function findClosestMatch(input: string, candidates: Iterable<string>): string | undefined {
  const query = input.toLowerCase()
  if (!query) return undefined

  let best: string | undefined
  let bestDistance = Infinity

  for (const candidate of candidates) {
    if (!candidate) continue
    const normalized = candidate.toLowerCase()
    if (query.length < 2) {
      if (normalized === query && candidate !== input) {
        return candidate
      }
      continue
    }
    const maxDistance = Math.min(
      3,
      Math.max(1, Math.floor(Math.max(query.length, normalized.length) * 0.4)),
    )
    const distance = editDistance(query, normalized)
    if (distance <= maxDistance && distance < bestDistance) {
      bestDistance = distance
      best = candidate
    }
  }

  return best
}
