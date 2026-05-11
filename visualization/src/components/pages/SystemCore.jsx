import React, { useState, useEffect, useRef } from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { checkTestingApiHealth, checkGatewayHealth, fetchEnclavePublicKey, TESTING_API, GATEWAY_API } from '../../hooks/useApi'
import styles from './SystemCore.module.css'

const HEALTH_POLL_MS = 10_000   // re-check every 10s

const BASE_SYSTEM_CHECKS = [
  { check: 'Swap Disabled',    status: 'PASS', lastVerified: '00:00:01', key: null },
  { check: 'KSM Disabled',     status: 'PASS', lastVerified: '00:00:01', key: null },
  { check: 'Redis No Persist', status: 'PASS', lastVerified: '00:00:02', key: null },
  { check: 'Parser Isolated',  status: 'PASS', lastVerified: '00:00:02', key: null },
  { check: 'TLS 1.3 Only',     status: 'WARN', lastVerified: '00:00:03', key: null },
  { check: 'VDF Rotating',     status: 'PASS', lastVerified: '00:00:58', key: null },
  { check: 'Kyber Keys Live',  status: 'PASS', lastVerified: '00:01:00', key: null },
  { check: 'Enclave Auth',     status: 'PASS', lastVerified: '00:00:01', key: null },
  { check: 'Testing API :9001', status: 'CHECKING', lastVerified: '—', key: 'testing_api' },
  { check: 'Security GW :8000', status: 'CHECKING', lastVerified: '—', key: 'gateway' },
]

const TOGGLES = [
  { id: 'semantic-fw',     label: 'Semantic Firewall',     default: true },
  { id: 'rate-limit',      label: 'Rate Limiting',         default: true },
  { id: 'session-pin',     label: 'Session Pinning',       default: true },
  { id: 'pqc-keys',        label: 'PQC Key Rotation',      default: true },
  { id: 'audit-log',       label: 'Audit Logging',         default: true },
  { id: 'parser-sandbox',  label: 'Parser Sandboxing',     default: true },
]

const LOG_LINES = [
  { t: '00:00.001', c: '$ CHRONO-VAULT V3.0 SYSTEM CORE // INITIALIZING', type: 'command' },
  { t: '00:00.123', c: 'Loading post-quantum cryptography stack...', type: 'output' },
  { t: '00:00.234', c: 'ML-KEM-1024 (Kyber1024) — ACTIVE', type: 'output' },
  { t: '00:00.445', c: 'AES-256-GCM encryption layer — ACTIVE', type: 'output' },
  { t: '00:00.567', c: 'Wesolowski VDF ticker — STARTED (60s rotation)', type: 'output' },
  { t: '00:00.891', c: 'Semantic firewall — ACTIVE (9 STRIP_PATTERNS loaded)', type: 'output' },
  { t: '00:01.112', c: 'Redis session store — CONNECTED (requirepass enforced)', type: 'output' },
  { t: '00:01.334', c: 'ChromaDB vector store — INITIALIZED', type: 'output' },
  { t: '00:01.556', c: 'Nginx gateway — LISTENING :8000 (TLS 1.2/1.3)', type: 'output' },
  { t: '00:01.778', c: '──────────────────────────────────────────────────', type: 'output' },
  { t: '00:01.890', c: '✓ ALL SYSTEMS OPERATIONAL', type: 'result' },
]


export default function SystemCore() {
  const { connectionMode, gatewayStatus } = useAttackContext()
  const [toggles, setToggles] = useState(() => Object.fromEntries(TOGGLES.map(t => [t.id, t.default])))
  const [countdown, setCountdown] = useState(42)
  const [tick, setTick]           = useState(47)
  const termRef                   = useRef(null)

  // Live health state
  const [apiOnline,    setApiOnline]    = useState(null)   // null = checking
  const [gwOnlineLocal, setGwOnline]   = useState(null)
  const [enclaveKey,   setEnclaveKey]  = useState(null)
  const [lastChecked,  setLastChecked] = useState('—')

  // VDF countdown
  useEffect(() => {
    const interval = setInterval(() => {
      setCountdown(c => {
        if (c <= 0) { setTick(t => t + 1); return 60 }
        return c - 1
      })
    }, 1000)
    return () => clearInterval(interval)
  }, [])

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight
  }, [])

  // ── Live health polling ───────────────────────────────────
  useEffect(() => {
    let cancelled = false
    async function poll() {
      const [apiOk, gwResult, keyData] = await Promise.all([
        checkTestingApiHealth(),
        checkGatewayHealth(),
        fetchEnclavePublicKey(),
      ])
      if (cancelled) return
      setApiOnline(apiOk)
      setGwOnline(gwResult.online)
      if (keyData) setEnclaveKey(keyData)
      setLastChecked(new Date().toLocaleTimeString('en-US', { hour12: false }))
    }
    poll()
    const id = setInterval(poll, HEALTH_POLL_MS)
    return () => { cancelled = true; clearInterval(id) }
  }, [])

  // Build dynamic system checks with live service statuses
  const systemChecks = BASE_SYSTEM_CHECKS.map(row => {
    if (row.key === 'testing_api') {
      const s = apiOnline === null ? 'CHECKING' : apiOnline ? 'PASS' : 'FAIL'
      return { ...row, status: s, lastVerified: lastChecked }
    }
    if (row.key === 'gateway') {
      const s = gwOnlineLocal === null ? 'CHECKING' : gwOnlineLocal ? 'PASS' : 'FAIL'
      return { ...row, status: s, lastVerified: lastChecked }
    }
    return row
  })

  // Enclave key display
  const pubKeyDisplay = enclaveKey?.public_key
    ? `${String(enclaveKey.public_key).slice(0, 16)}...`
    : 'a3f9b2c1d4e5f6a7...'
  const keyAlgorithm  = enclaveKey?.algorithm  || 'ML-KEM-1024 (NIST Level 5)'
  const keySize       = enclaveKey?.key_size    || '1568 bytes (Kyber1024)'

  const getLineColor = (type) => {
    if (type === 'command') return 'var(--cyan)'
    if (type === 'result') return 'var(--green)'
    return 'var(--green)'
  }

  const secs = String(countdown % 60).padStart(2, '0')
  const mins = String(Math.floor(countdown / 60)).padStart(2, '0')


  return (
    <div className={styles.page}>
      <div className={styles.left}>
        {/* Terminal */}
        <div className={styles.termCard}>
          <div className={styles.termHeader}>
            <div style={{ display: 'flex', gap: 5 }}>
              <span style={{ width: 11, height: 11, borderRadius: '50%', background: '#ff5f57', display: 'block' }} />
              <span style={{ width: 11, height: 11, borderRadius: '50%', background: '#ffbd2e', display: 'block' }} />
              <span style={{ width: 11, height: 11, borderRadius: '50%', background: '#28ca41', display: 'block' }} />
            </div>
            <span className={styles.termTitle}>GLOBAL.SYS.LOG // LIVE STREAM</span>
            <span className={`badge badge-green`} style={{ fontSize: 9 }}>LIVE</span>
          </div>
          <div className={styles.termBody} ref={termRef}>
            {LOG_LINES.map((line, i) => (
              <div key={i} className={styles.termLine}>
                <span className={styles.termTime}>[{line.t}]</span>
                <span style={{ color: getLineColor(line.type), fontFamily: 'var(--font-mono)', fontSize: 12 }}>{line.c}</span>
              </div>
            ))}
            <div className={styles.termLine}>
              <span className={styles.termTime}>[live]</span>
              <span style={{ color: 'var(--green)', fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                <span className="cursor-blink" />
              </span>
            </div>
          </div>
        </div>

        {/* System Health Matrix */}
        <div className={styles.matrixCard}>
          <div className="section-header"><span className="section-title">System Health Matrix</span></div>
          <table className={styles.matrixTable}>
            <thead>
              <tr>
                <th className={styles.mth}>CHECK</th>
                <th className={styles.mth}>STATUS</th>
                <th className={styles.mth}>LAST VERIFIED</th>
              </tr>
            </thead>
            <tbody>
              {systemChecks.map((row, i) => (
                <tr key={i} className={styles.mtr}>
                  <td className={styles.mtd}>{row.check}</td>
                  <td className={styles.mtd}>
                    <span className={`badge ${
                      row.status === 'PASS'     ? 'badge-green'
                    : row.status === 'WARN'     ? 'badge-yellow'
                    : row.status === 'CHECKING' ? 'badge-cyan'
                    : 'badge-red'
                    }`}>
                      {row.status === 'PASS'     ? '✓ PASS'
                     : row.status === 'WARN'     ? '⚠ WARN'
                     : row.status === 'CHECKING' ? '… CHK'
                     : '✗ FAIL'}
                    </span>
                  </td>
                  <td className={`${styles.mtd} ${styles.mono}`}>{row.lastVerified}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className={styles.right}>
        {/* Toggles */}
        <div className={styles.configCard}>
          <div className="section-header"><span className="section-title">System Configuration</span></div>
          <div className={styles.toggleList}>
            {TOGGLES.map(t => (
              <div key={t.id} className={styles.toggleRow}>
                <div className={styles.toggleInfo}>
                  <div className={styles.toggleLabel}>{t.label}</div>
                  <div className={styles.toggleStatus} style={{ color: toggles[t.id] ? 'var(--green)' : 'var(--red)' }}>
                    {toggles[t.id] ? 'ENABLED' : 'DISABLED'}
                  </div>
                </div>
                <label className="toggle">
                  <input
                    type="checkbox" checked={toggles[t.id]}
                    onChange={() => setToggles(p => ({ ...p, [t.id]: !p[t.id] }))}
                  />
                  <span className="toggle-slider" />
                </label>
              </div>
            ))}
          </div>
        </div>

        {/* Enclave Key Status */}
        <div className={styles.enclaveCard}>
          <div className="section-header"><span className="section-title">Enclave Key Status</span></div>
          <div className={styles.enclaveFields}>
            <div className={styles.enclaveRow}>
              <span className={styles.enclaveLabel}>PUBLIC KEY</span>
              <span className={styles.enclaveVal} style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: enclaveKey ? 'var(--green)' : 'var(--cyan)' }}>
                {pubKeyDisplay}
                {enclaveKey && <span className="badge badge-green" style={{ marginLeft: 6, fontSize: 8 }}>LIVE</span>}
              </span>
            </div>
            <div className={styles.enclaveRow}>
              <span className={styles.enclaveLabel}>NEXT ROTATION</span>
              <span className={styles.countdown}>{mins}:{secs}</span>
            </div>
            <div className={styles.enclaveRow}>
              <span className={styles.enclaveLabel}>VDF TICK</span>
              <span className={styles.enclaveVal}>Tick #{tick}</span>
            </div>
            <div className={styles.enclaveRow}>
              <span className={styles.enclaveLabel}>KEY SIZE</span>
              <span className={styles.enclaveVal}>{keySize}</span>
            </div>
            <div className={styles.enclaveRow}>
              <span className={styles.enclaveLabel}>ALGORITHM</span>
              <span className={styles.enclaveVal} style={{ color: 'var(--green)' }}>{keyAlgorithm}</span>
            </div>
          </div>
          <div className={styles.divider} />
          <div className={styles.keyBar}>
            <div className={styles.keyBarFill} style={{ width: `${(countdown / 60) * 100}%` }} />
          </div>
          <div className={styles.keyBarLabel}>Key lifetime: {Math.round((countdown / 60) * 100)}% remaining</div>
        </div>
      </div>
    </div>
  )
}
