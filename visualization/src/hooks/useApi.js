// hooks/useApi.js
// ============================================================
// Centralised API client for Chrono-Vault Visualization
//
// Servers:
//   - Testing System: http://localhost:9001  (attack orchestration)
//   - Security System: http://localhost:8000 (gateway / enclave)
//
// Features:
//   - Health-checks both servers on mount
//   - Returns connectionMode: 'live' | 'offline'
//   - Typed wrappers for every endpoint
//   - Auto-determines online/offline gracefully
// ============================================================

export const TESTING_API = 'http://localhost:9001'
export const GATEWAY_API = 'http://localhost:8000'

const DEFAULT_TIMEOUT = 8000   // ms

/** Fetch with a timeout so we don't hang indefinitely */
async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, { ...options, signal: controller.signal })
    return res
  } finally {
    clearTimeout(timer)
  }
}

// ── Health checks ─────────────────────────────────────────────

/** Returns true if the testing API (port 9001) is reachable */
export async function checkTestingApiHealth() {
  try {
    const res = await fetchWithTimeout(`${TESTING_API}/health`, {}, 4000)
    if (!res.ok) return false
    const data = await res.json()
    return data?.status === 'healthy'
  } catch {
    return false
  }
}

/** Returns { online, data } for the security system gateway (port 8000) */
export async function checkGatewayHealth() {
  try {
    const res = await fetchWithTimeout(`${GATEWAY_API}/health`, {}, 4000)
    if (!res.ok) return { online: false, data: null }
    const data = await res.json()
    return { online: data?.status === 'healthy', data }
  } catch {
    return { online: false, data: null }
  }
}

// ── Attack listing ────────────────────────────────────────────

/** Fetch all registered attacks from the testing system */
export async function fetchAttacks(category = null) {
  const url = category
    ? `${TESTING_API}/attacks?category=${encodeURIComponent(category)}`
    : `${TESTING_API}/attacks`
  const res = await fetchWithTimeout(url)
  if (!res.ok) throw new Error(`fetchAttacks: HTTP ${res.status}`)
  return res.json() // { attacks: [...], total: N }
}

/** Fetch metadata for a single attack */
export async function fetchAttack(attackId) {
  const res = await fetchWithTimeout(`${TESTING_API}/attacks/${attackId}`)
  if (!res.ok) throw new Error(`fetchAttack(${attackId}): HTTP ${res.status}`)
  return res.json()
}

// ── Attack execution ──────────────────────────────────────────

/** Trigger a single attack. Returns { job_id, attack_id, status, stream } */
export async function runAttack(attackId) {
  const res = await fetchWithTimeout(`${TESTING_API}/attacks/${attackId}/run`, { method: 'POST' })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.detail || `runAttack: HTTP ${res.status}`)
  }
  return res.json()
}

/** Trigger all attacks. Returns { job_id, total_attacks, status, stream } */
export async function runAllAttacks() {
  const res = await fetchWithTimeout(`${TESTING_API}/attacks/run-all`, { method: 'POST' })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.detail || `runAllAttacks: HTTP ${res.status}`)
  }
  return res.json()
}

/** Trigger all attacks in a category */
export async function runAttackCategory(category) {
  const res = await fetchWithTimeout(
    `${TESTING_API}/attacks/run-category/${encodeURIComponent(category)}`,
    { method: 'POST' }
  )
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.detail || `runCategory: HTTP ${res.status}`)
  }
  return res.json()
}

// ── Results ───────────────────────────────────────────────────

/** Fetch the stored JSON result for a completed attack */
export async function fetchResult(attackId) {
  const res = await fetchWithTimeout(`${TESTING_API}/attacks/${attackId}/result`)
  if (res.status === 404) return null   // Not yet run — not an error
  if (!res.ok) throw new Error(`fetchResult(${attackId}): HTTP ${res.status}`)
  return res.json()
}

/** Aggregated security score + by_category breakdown */
export async function fetchSummary() {
  const res = await fetchWithTimeout(`${TESTING_API}/results/summary`)
  if (!res.ok) throw new Error(`fetchSummary: HTTP ${res.status}`)
  return res.json()
}

/** Current running attack status (progress, queue, etc.) */
export async function fetchLiveStatus() {
  const res = await fetchWithTimeout(`${TESTING_API}/results/live`, {}, 3000)
  if (!res.ok) throw new Error(`fetchLiveStatus: HTTP ${res.status}`)
  return res.json()
}

/** Delete all stored results. Returns { deleted, status } */
export async function clearResults() {
  const res = await fetchWithTimeout(`${TESTING_API}/results`, { method: 'DELETE' })
  if (!res.ok) throw new Error(`clearResults: HTTP ${res.status}`)
  return res.json()
}

// ── Security System (Gateway) ─────────────────────────────────

/** Fetch the enclave's current ML-KEM public key info */
export async function fetchEnclavePublicKey() {
  try {
    const res = await fetchWithTimeout(`${GATEWAY_API}/enclave/public-key`, {}, 5000)
    if (!res.ok) return null
    return res.json()
  } catch {
    return null
  }
}

// ── Utility ───────────────────────────────────────────────────

/**
 * Map a raw API attack object (from /attacks) to a UI-compatible shape
 * that merges with mock data defaults for fields not provided by the API.
 */
export function normalizeApiAttack(apiAttack) {
  return {
    // Core identity from API
    id:                         apiAttack.id,
    name:                       apiAttack.name,
    category:                   apiAttack.category,
    tool:                       apiAttack.tool,
    cvss_score:                 apiAttack.cvss_score ?? 5.0,
    mitre_id:                   apiAttack.mitre_id ?? '',
    mitre_name:                 apiAttack.mitre_name ?? '',
    target_component:           apiAttack.target_component ?? 'unknown',
    description:                apiAttack.description ?? '',
    estimated_duration_seconds: apiAttack.estimated_duration_seconds ?? 30,
    // Runtime state (starts pending, updated by WS / result fetch)
    status:                     apiAttack.status ?? 'PENDING',
    defense_triggered:          apiAttack.defense_triggered ?? null,
    duration_ms:                apiAttack.duration_ms ?? null,
    terminal_lines:             apiAttack.terminal_lines ?? [],
    defense_response:           apiAttack.defense_response ?? null,
    findings:                   apiAttack.findings ?? [],
  }
}

/**
 * Map a result JSON (from /attacks/{id}/result) into the attack shape.
 * This patches a stale attack object with real result data.
 */
export function normalizeApiResult(result) {
  // Convert raw_output (array of strings from API) to terminal line objects
  // that AttackTerminal.jsx expects: { time, content, type }
  const rawLines = result.raw_output ?? result.terminal_lines ?? []
  const terminalLines = rawLines.map((line, i) => {
    let type = 'output'
    if (typeof line === 'object') return line  // already normalized
    const s = String(line)
    if (s.startsWith('$ '))                  type = 'command'
    else if (s.startsWith('[ERROR]') || s.startsWith('[FATAL]') || s.startsWith('[TIMEOUT]')) type = 'error'
    else if (s.startsWith('[ATTACK') || s.startsWith('[TARGET') || s.startsWith('[STATUS') ||
             s.startsWith('[BLOCKED') || s.startsWith('[PENETRATED') || s.startsWith('[PARTIAL') ||
             s.startsWith('[PREP') || s.startsWith('[HYDRA') || s.startsWith('[TEST') ||
             s.startsWith('[SCANNING') || s.startsWith('[TOTAL') || s.startsWith('✓') ||
             s.startsWith('⚠') || s.startsWith('🔴'))                type = 'result'
    else if (s.startsWith('─'))              type = 'separator'
    return { time: `+${String(i).padStart(2,'0')}s`, content: s, type }
  })

  return {
    status:            result.status,
    defense_triggered: result.defense_triggered,
    duration_ms:       result.duration_ms,
    defense_response:  result.defense_response ?? null,
    findings:          result.findings ?? [],
    terminal_lines:    terminalLines,
    cvss_score:        result.cvss_score,
  }
}
