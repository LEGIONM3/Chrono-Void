import React, { useState } from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { useScoreCalculator } from '../../hooks/useScoreCalculator'
import { getStatusBadgeClass, getCvssBadgeClass, getScoreColor } from '../../utils/statusColors'
import { formatDuration, formatCvss, formatCategory } from '../../utils/formatters'
import { THREAT_COVERAGE } from '../../data/mockData'
import ScoreRing from '../ScoreRing/ScoreRing'
import styles from './Dashboard.module.css'

// Compute score delta vs last stored score
function getScoreDelta(currentScore) {
  try {
    const prev = parseFloat(localStorage.getItem('chrono_prev_score'))
    if (isNaN(prev)) return null
    const delta = currentScore - prev
    if (delta === 0) return null
    return delta
  } catch {
    return null
  }
}

function StatCard({ label, value, suffix, sub, color, pulse, delta }) {
  return (
    <div className={styles.statCard}>
      <div className={styles.statLabel}>{label}</div>
      <div className={styles.statValue}>
        <span style={{ color, animation: pulse ? 'pulse 1s ease infinite' : 'none', display: 'inline-block' }}>{value}</span>
        {suffix && <span className={styles.statSuffix}>{suffix}</span>}
      </div>
      <div className={styles.statSub}>{sub}</div>
      {delta && <div className={styles.statDelta} style={{ color: 'var(--green)' }}>{delta}</div>}
    </div>
  )
}

const SORT_KEYS = ['status', 'name', 'cvss_score', 'duration_ms']

export default function Dashboard({ onNavigate }) {
  const { attacks, selectAttack, connectionMode, summary, liveStatus, runningAll } = useAttackContext()
  const { score: localScore, blocked: localBlocked, partial: localPartial, penetrated: localPenetrated, pending } = useScoreCalculator(attacks)
  const [sortKey, setSortKey] = useState('status')
  const [sortDir, setSortDir] = useState(1)

  // Use real summary score when live, otherwise local calculation
  const score    = (connectionMode === 'live' && summary?.security_score != null) ? summary.security_score : localScore
  const blocked  = (connectionMode === 'live' && summary?.blocked  != null) ? summary.blocked  : localBlocked
  const partial  = (connectionMode === 'live' && summary?.partial  != null) ? summary.partial  : localPartial
  const penetrated = (connectionMode === 'live' && summary?.penetrated != null) ? summary.penetrated : localPenetrated

  const scoreColor  = getScoreColor(score)
  const running     = attacks.filter(a => a.status === 'RUNNING').length
  const scoreDelta  = getScoreDelta(score)
  const progress    = liveStatus?.progress_percent ?? 0
  const currentAtk  = liveStatus?.current_attack_name ?? ''

  const recent = [...attacks]
    .filter(a => a.status !== 'PENDING')
    .sort((a, b) => {
      let av = a[sortKey] ?? 0, bv = b[sortKey] ?? 0
      if (typeof av === 'string') av = av.toLowerCase()
      if (typeof bv === 'string') bv = bv.toLowerCase()
      return av < bv ? -sortDir : av > bv ? sortDir : 0
    })

  const handleSort = (key) => {
    if (sortKey === key) setSortDir(d => -d)
    else { setSortKey(key); setSortDir(1) }
  }

  return (
    <div className={styles.page}>
      {/* Run-all progress bar */}
      {runningAll && (
        <div style={{ marginBottom: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            <span>⚡ RUNNING: {currentAtk || 'Preparing...'}</span>
            <span>{Math.round(progress)}%</span>
          </div>
          <div style={{ height: 3, background: 'var(--bg-card)', borderRadius: 2, overflow: 'hidden' }}>
            <div style={{ height: '100%', width: `${progress}%`, background: 'var(--cyan)', borderRadius: 2, transition: 'width 0.4s ease' }} />
          </div>
        </div>
      )}

      {/* Stat Cards */}
      <div className={styles.statsGrid}>
        {/* Score card with ring */}
        <div className={`${styles.statCard} ${styles.scoreCard}`}>
          <div className={styles.scoreInner}>
            <ScoreRing score={score} size={100} strokeWidth={8} />
            <div className={styles.scoreInfo}>
              <div className={styles.statLabel}>SECURITY SCORE</div>
              <div className={styles.statSub} style={{ color: scoreColor }}>
                {score >= 90 ? 'SECURE' : score >= 70 ? 'ALERT' : 'CRITICAL'}
              </div>
              {scoreDelta !== null && (
                <div className={styles.statDelta} style={{ color: scoreDelta >= 0 ? 'var(--green)' : 'var(--red)' }}>
                  {scoreDelta >= 0 ? '▲' : '▼'} {Math.abs(scoreDelta).toFixed(1)}pts since last run
                </div>
              )}
              {scoreDelta === null && (
                <div className={styles.statDelta} style={{ color: 'var(--text-muted)' }}>— first run</div>
              )}
            </div>
          </div>
        </div>

        <StatCard
          label="ATTACKS BLOCKED" value={blocked} sub={`of ${attacks.length} total attacks`}
          color="var(--green)"
        />
        <StatCard
          label="ACTIVE THREATS" value={partial + penetrated}
          sub={`${partial} PARTIAL · ${penetrated} PENETRATED`}
          color={partial + penetrated > 0 ? 'var(--red)' : 'var(--green)'}
          pulse={penetrated > 0}
        />
        <StatCard
          label="SYSTEM UPTIME" value="99.998" suffix="%"
          sub={`T-MINUS ${String(pending).padStart(2,'0')} PENDING`}
          color="var(--cyan)"
        />
      </div>

      {/* Main panels */}
      <div className={styles.panels}>
        {/* Recent activity */}
        <div className={styles.activityPanel}>
          <div className="section-header">
            <span className="section-title">Recent Attack Activity</span>
            <span className={`badge badge-grey`}>{recent.length} completed</span>
          </div>

          <div className={styles.tableWrapper}>
            <table className={styles.table}>
              <thead>
                <tr>
                  {[['status','STATUS'],['name','ATTACK NAME'],['tool','TOOL'],['cvss_score','CVSS'],['duration_ms','DURATION']].map(([k, label]) => (
                    <th key={k} className={styles.th} onClick={() => handleSort(k)}>
                      {label} {sortKey === k ? (sortDir === 1 ? '↑' : '↓') : ''}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {recent.map(a => (
                  <tr key={a.id} className={styles.tr} onClick={() => { selectAttack(a.id); onNavigate('attack-center') }}>
                    <td className={styles.td}>
                      <span className={`badge ${getStatusBadgeClass(a.status)}`}>{a.status}</span>
                    </td>
                    <td className={styles.td}>
                      <div className={styles.attackName}>{a.name}</div>
                      <div className={styles.attackMeta}>{formatCategory(a.category)}</div>
                    </td>
                    <td className={`${styles.td} ${styles.mono}`}>{a.tool}</td>
                    <td className={styles.td}>
                      <span className={`badge ${getCvssBadgeClass(a.cvss_score)}`}>{formatCvss(a.cvss_score)}</span>
                    </td>
                    <td className={`${styles.td} ${styles.mono}`}>{formatDuration(a.duration_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Threat coverage */}
        <div className={styles.coveragePanel}>
          <div className="section-header">
            <span className="section-title">Threat Model Coverage</span>
          </div>
          <div className={styles.coverageGrid}>
            {THREAT_COVERAGE.map((item, i) => (
              <div key={i} className={`coverage-pill ${item.status}`}>
                <span>{item.status === 'pending' ? '○' : item.status === 'partial' ? '◑' : '✓'}</span>
                <span>{item.label}</span>
              </div>
            ))}
          </div>

          <div className={styles.divider} />

          {/* Mini score breakdown */}
          <div className={styles.coverageSummary}>
            <div className={styles.coverageRow}>
              <span style={{ color: 'var(--green)' }}>■</span>
              <span className={styles.coverageLabel}>BLOCKED</span>
              <span className={styles.coverageCount} style={{ color: 'var(--green)' }}>{blocked}</span>
            </div>
            <div className={styles.coverageRow}>
              <span style={{ color: 'var(--yellow)' }}>▲</span>
              <span className={styles.coverageLabel}>PARTIAL</span>
              <span className={styles.coverageCount} style={{ color: 'var(--yellow)' }}>{partial}</span>
            </div>
            <div className={styles.coverageRow}>
              <span style={{ color: 'var(--red)' }}>●</span>
              <span className={styles.coverageLabel}>PENETRATED</span>
              <span className={styles.coverageCount} style={{ color: 'var(--red)' }}>{penetrated}</span>
            </div>
            <div className={styles.coverageRow}>
              <span style={{ color: 'var(--text-muted)' }}>○</span>
              <span className={styles.coverageLabel}>PENDING</span>
              <span className={styles.coverageCount} style={{ color: 'var(--text-muted)' }}>{pending}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
