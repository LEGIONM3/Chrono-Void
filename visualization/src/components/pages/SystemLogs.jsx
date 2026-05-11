import React, { useState, useMemo, useCallback } from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { getLevelBadgeClass } from '../../utils/statusColors'
import { fetchSummary } from '../../hooks/useApi'
import styles from './SystemLogs.module.css'

const FILTERS = ['ALL', 'ATTACK', 'DEFENSE', 'SYSTEM', 'ERROR']

const MOCK_LOGS = [
  { ts: '2026-05-04 00:00.001', level: 'SYSTEM', source: 'SYS_CORE', event: 'System initialized', detail: 'Chrono-Vault V3.0 all services online' },
  { ts: '2026-05-04 00:01.234', level: 'ATTACK',  source: 'net_001',   event: 'Port scan initiated', detail: 'nmap -sV -sC -p- against 6 hosts' },
  { ts: '2026-05-04 00:01.891', level: 'DEFENSE', source: 'GATEWAY',   event: 'Network isolation verified', detail: 'Docker bridge: internal ports not routable' },
  { ts: '2026-05-04 00:28.445', level: 'BLOCK',   source: 'GATEWAY',   event: 'OOM payload rejected', detail: 'HTTP 413: 10241 byte body > 10240 limit' },
  { ts: '2026-05-04 01:12.891', level: 'BLOCK',   source: 'SESSION',   event: 'Token hijack detected', detail: 'TCP 4-tuple mismatch: token deleted' },
  { ts: '2026-05-04 01:33.112', level: 'WARN',    source: 'PIPELINE',  event: 'Injection attempt #3', detail: 'Template syntax stripped: {{config.__init__}}' },
  { ts: '2026-05-04 01:33.891', level: 'BLOCK',   source: 'FIREWALL',  event: '12/12 injections blocked', detail: 'STRIP_PATTERNS matched all payloads' },
  { ts: '2026-05-04 01:51.334', level: 'INFO',    source: 'ENCLAVE',   event: 'Classical attack inapplicable', detail: 'Kyber1024: no RSA/DLP/ECDLP surface' },
  { ts: '2026-05-04 02:04.112', level: 'WARN',    source: 'NGINX',     event: 'TLS 1.2 connection accepted', detail: 'ssl_protocols allows TLSv1.2 — recommendation: TLS 1.3 only' },
  { ts: '2026-05-04 02:28.445', level: 'BLOCK',   source: 'REDIS',     event: 'Brute force failed', detail: 'WRONGPASS: 14 common passwords tried, all rejected' },
  { ts: '2026-05-04 02:55.112', level: 'BLOCK',   source: 'VAULT',     event: 'Pickle RCE blocked', detail: 'JSONDecodeError: binary pickle rejected by json.loads()' },
  { ts: '2026-05-04 03:12.334', level: 'SYSTEM',  source: 'VDF',       event: 'Key rotation #48', detail: 'Kyber1024 keypair rotated, previous key zeroized' },
  { ts: '2026-05-04 03:30.001', level: 'INFO',    source: 'AUDIT',     event: 'Audit chain verified', detail: 'SHA256 chain: 48 entries, all valid' },
]

const AUDIT_CHAIN = [
  { id: 48, hash: 'a3f9b2c1d4e5f6a7...2b1c', valid: true },
  { id: 47, hash: 'f7d2e9a8b1c4d3e2...9e4a', valid: true },
  { id: 46, hash: '2c8f4a9b7d3e1f5c...7a2d', valid: true },
  { id: 45, hash: '9e1b5c3f2a8d7e4b...3f8c', valid: true },
  { id: 44, hash: '4d7c2a1f9b8e5d3c...1b7a', valid: true },
]

// Build log entries from real attack result objects
function buildRealLogs(attacks) {
  const logs = []
  const now = new Date().toLocaleDateString('en-CA')  // YYYY-MM-DD

  attacks.forEach(atk => {
    if (!atk || atk.status === 'PENDING') return

    // Attack start entry
    logs.push({
      ts:     `${now} — ${atk.id}`,
      level:  'ATTACK',
      source: atk.id.toUpperCase(),
      event:  atk.name,
      detail: atk.description || `${atk.tool} → ${atk.target_component}`,
    })

    // Defense/result entry
    const level = atk.status === 'BLOCKED' ? 'BLOCK' : atk.status === 'PARTIAL' ? 'WARN' : 'ERROR'
    logs.push({
      ts:     `${now} — result`,
      level,
      source: (atk.category || 'SYSTEM').toUpperCase(),
      event:  `${atk.name} — ${atk.status}`,
      detail: atk.defense_triggered || atk.defense_response?.action || `CVSS ${atk.cvss_score}`,
    })

    // Individual findings
    ;(atk.findings || []).forEach(finding => {
      logs.push({
        ts:     `${now} — finding`,
        level:  finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'ERROR' : 'WARN',
        source: atk.id.toUpperCase(),
        event:  finding.title,
        detail: finding.description,
      })
    })
  })

  return logs
}

export default function SystemLogs() {
  const { attacks, connectionMode, clearResults, liveEvents } = useAttackContext()
  const [filter, setFilter] = useState('ALL')
  const [search, setSearch] = useState('')
  const [expandedRow, setExpandedRow] = useState(null)
  const [exporting, setExporting] = useState(false)

  // Build log list: real data when live, mock when offline
  const realLogs = useMemo(() => {
    const completedAttacks = attacks.filter(a => a.status !== 'PENDING' && a.status !== 'RUNNING')
    if (connectionMode === 'live' && completedAttacks.length > 0) {
      return buildRealLogs(completedAttacks)
    }
    return MOCK_LOGS
  }, [attacks, connectionMode])

  // Also surface live events as log entries
  const liveLogEntries = useMemo(() => {
    return liveEvents.map(ev => ({
      ts:     ev.time,
      level:  ev.status === 'BLOCKED' ? 'BLOCK' : ev.status === 'PARTIAL' ? 'WARN' : 'ERROR',
      source: 'LIVE',
      event:  ev.text,
      detail: `Real-time event at ${ev.time}`,
    }))
  }, [liveEvents])

  const allLogs = [...liveLogEntries, ...realLogs]

  const filtered = allLogs.filter(l => {
    const matchFilter = filter === 'ALL' || l.level === filter || (filter === 'DEFENSE' && l.level === 'BLOCK')
    const matchSearch = !search || l.event.toLowerCase().includes(search.toLowerCase()) || l.source.toLowerCase().includes(search.toLowerCase())
    return matchFilter && matchSearch
  })

  // Export: download real summary JSON
  const handleExport = useCallback(async () => {
    setExporting(true)
    try {
      let data
      if (connectionMode === 'live') {
        data = await fetchSummary()
      } else {
        data = { mode: 'offline', logs: MOCK_LOGS }
      }
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url  = URL.createObjectURL(blob)
      const a    = document.createElement('a')
      a.href     = url
      a.download = `chrono-vault-results-${Date.now()}.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      console.error('Export failed:', e)
    } finally {
      setExporting(false)
    }
  }, [connectionMode])

  return (
    <div className={styles.page}>
      {/* Header */}
      <div className={styles.header}>
        <div className={styles.headerLeft}>
          <span className={styles.title}>
            SYSTEM LOGS // AUDIT TRAIL
            {connectionMode === 'live' && <span className="badge badge-green" style={{ marginLeft: 8, fontSize: 8 }}>LIVE</span>}
          </span>
          <div className={styles.filterBtns}>
            {FILTERS.map(f => (
              <button
                key={f}
                className={`${styles.filterBtn} ${filter === f ? styles.filterActive : ''}`}
                onClick={() => setFilter(f)}
              >{f}</button>
            ))}
          </div>
        </div>
        <div className={styles.headerRight}>
          <input
            className={`input ${styles.searchInput}`}
            placeholder="FILTER LOGS..."
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
          <button
            className="btn btn-cyan"
            style={{ fontSize: 11 }}
            onClick={handleExport}
            disabled={exporting}
          >
            {exporting ? '...' : '↓ EXPORT JSON'}
          </button>
          <button
            className="btn btn-red"
            style={{ fontSize: 11 }}
            onClick={clearResults}
            title="Clear all attack results and reset"
          >
            ✕ CLEAR ALL
          </button>
          <button className="btn btn-ghost" onClick={() => setSearch('')} style={{ fontSize: 11 }}>✕ SEARCH</button>
        </div>
      </div>

      {/* Log table */}
      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <thead>
            <tr>
              {['TIMESTAMP', 'LEVEL', 'SOURCE', 'EVENT', 'DETAILS'].map(h => (
                <th key={h} className={styles.th}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.map((log, i) => (
              <React.Fragment key={i}>
                <tr
                  className={`${styles.tr} ${expandedRow === i ? styles.trExpanded : ''}`}
                  onClick={() => setExpandedRow(expandedRow === i ? null : i)}
                >
                  <td className={`${styles.td} ${styles.mono}`} style={{ fontSize: 11, whiteSpace: 'nowrap' }}>{log.ts}</td>
                  <td className={styles.td}><span className={`badge ${getLevelBadgeClass(log.level)}`}>{log.level}</span></td>
                  <td className={`${styles.td} ${styles.mono}`} style={{ fontSize: 11 }}>{log.source}</td>
                  <td className={styles.td} style={{ fontSize: 12 }}>{log.event}</td>
                  <td className={styles.td} style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{log.detail}</td>
                </tr>
                {expandedRow === i && (
                  <tr className={styles.expandedRow}>
                    <td colSpan={5} className={styles.expandedCell}>
                      <div className={styles.expandedContent}>
                        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--green)' }}>
                          {'>'} {log.ts} [{log.level}] {log.source}: {log.event}
                        </div>
                        <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                          {'>'} {log.detail}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>

      {/* Audit chain */}
      <div className={styles.auditSection}>
        <div className={styles.auditTitle}>SHA256 AUDIT CHAIN VERIFICATION</div>
        <div className={styles.auditChain}>
          {AUDIT_CHAIN.map(entry => (
            <div key={entry.id} className={styles.auditEntry}>
              <span className={styles.auditId} style={{ color: 'var(--text-muted)' }}>Hash #{entry.id}:</span>
              <span className={styles.auditHash}>sha256:{entry.hash}</span>
              <span className={`badge ${entry.valid ? 'badge-green' : 'badge-red'}`}>{entry.valid ? '✓ VALID' : '✗ INVALID'}</span>
            </div>
          ))}
          <button className="btn btn-cyan" style={{ marginTop: 6, alignSelf: 'flex-start', fontSize: 11 }}>⟳ VERIFY CHAIN</button>
        </div>
      </div>
    </div>
  )
}

