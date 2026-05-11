export function formatDuration(ms) {
  if (!ms) return '--'
  if (ms < 1000) return `${ms}ms`
  const s = (ms / 1000).toFixed(1)
  return `${s}s`
}

export function formatDurationLong(ms) {
  if (!ms) return '00:00'
  const totalSec = Math.floor(ms / 1000)
  const m = Math.floor(totalSec / 60).toString().padStart(2, '0')
  const s = (totalSec % 60).toString().padStart(2, '0')
  return `${m}:${s}`
}

export function formatElapsed(startTime) {
  if (!startTime) return '00:00'
  const ms = Date.now() - startTime
  return formatDurationLong(ms)
}

export function formatCvss(score) {
  return score?.toFixed(1) ?? '0.0'
}

export function formatCategory(cat) {
  const map = {
    network: 'NETWORK',
    gateway: 'GATEWAY',
    ratelimit: 'RATE LIMIT',
    session: 'SESSION',
    prompt_injection: 'INJECTION',
    crypto: 'CRYPTO',
    container: 'CONTAINER',
    redis: 'REDIS',
    rag: 'RAG'
  }
  return map[cat] || cat?.toUpperCase() || 'UNKNOWN'
}

export function formatTimestamp() {
  const now = new Date()
  return now.toISOString().replace('T', ' ').slice(0, 19)
}

export function truncate(str, max = 40) {
  if (!str) return ''
  return str.length > max ? str.slice(0, max) + '...' : str
}

export function calcSecurityScore(attacks) {
  if (!attacks || attacks.length === 0) return 100
  let score = 100
  for (const a of attacks) {
    if (a.status === 'PENETRATED') score -= a.cvss_score * 3
    else if (a.status === 'PARTIAL') score -= a.cvss_score * 1
  }
  return Math.max(0, Math.min(100, Math.round(score)))
}
