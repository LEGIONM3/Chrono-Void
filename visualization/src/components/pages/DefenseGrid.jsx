import React from 'react'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts'
import { useAttackContext } from '../../context/AttackContext'
import { useScoreCalculator } from '../../hooks/useScoreCalculator'
import { MOCK_COMPONENT_SCORES } from '../../data/mockData'
import ThreatMap from '../ThreatMap/ThreatMap'
import ScoreRing from '../ScoreRing/ScoreRing'
import ComponentBars from '../ComponentBars/ComponentBars'
import LiveEventFeed from '../LiveEventFeed/LiveEventFeed'
import styles from './DefenseGrid.module.css'

// Build component scores from real summary by_category data
function buildComponentScores(summary) {
  if (!summary?.by_category) return null
  const cat = summary.by_category
  const scores = {}
  // Map API categories to component display names
  const MAP = {
    network:          'gateway',
    gateway:          'gateway',
    ratelimit:        'gateway',
    session:          'gateway',
    prompt_injection: 'ai_pipeline',
    crypto:           'rust_enclave',
    container:        'gateway',
    redis:            'redis',
    rag:              'vector_vault',
  }
  // Accumulate blocked/total per component
  const acc = {}
  for (const [category, stats] of Object.entries(cat)) {
    const comp = MAP[category] || 'gateway'
    if (!acc[comp]) acc[comp] = { blocked: 0, total: 0 }
    const total = (stats.blocked || 0) + (stats.partial || 0) + (stats.penetrated || 0) + (stats.error || 0)
    acc[comp].blocked += stats.blocked || 0
    acc[comp].total   += total
  }
  // Convert to 0-100 scores
  for (const [comp, { blocked, total }] of Object.entries(acc)) {
    scores[comp] = total > 0 ? Math.round((blocked / total) * 100) : 100
  }
  return scores
}

const DONUT_COLORS = { BLOCKED: '#00ff88', PARTIAL: '#ffb800', PENETRATED: '#ff3d3d', PENDING: '#3d5080' }

export default function DefenseGrid() {
  const { attacks, liveEvents, summary, connectionMode } = useAttackContext()
  const { score, blocked, partial, penetrated, pending } = useScoreCalculator(attacks)
  const runningAttack = attacks.find(a => a.status === 'RUNNING')

  // Use real component scores when available, fall back to mock
  const realComponentScores = (connectionMode === 'live' && summary) ? buildComponentScores(summary) : null
  const componentScores = realComponentScores || MOCK_COMPONENT_SCORES

  const donutData = [
    { name: 'BLOCKED',    value: (connectionMode === 'live' && summary?.blocked    != null) ? summary.blocked    : (blocked    || 0) },
    { name: 'PARTIAL',    value: (connectionMode === 'live' && summary?.partial    != null) ? summary.partial    : (partial    || 0) },
    { name: 'PENETRATED', value: (connectionMode === 'live' && summary?.penetrated != null) ? summary.penetrated : (penetrated || 0) },
    { name: 'PENDING',    value: pending || 0 },
  ].filter(d => d.value > 0)

  return (
    <div className={styles.page}>
      {/* Top: Network map */}
      <div className={styles.mapSection}>
        <div className={styles.sectionHead}>
          <span className="section-title">Network Threat Map</span>
          {runningAttack && (
            <span className={`badge badge-red`} style={{ animation: 'pulse 0.8s ease infinite' }}>
              ATTACK IN PROGRESS — {runningAttack.name}
            </span>
          )}
        </div>
        <ThreatMap runningAttack={runningAttack} />
      </div>

      {/* Bottom: 4 panels */}
      <div className={styles.bottomRow}>
        {/* Panel 1: Score ring */}
        <div className={styles.panel}>
          <div className={styles.panelTitle}>SECURITY SCORE</div>
          <div className={styles.scoreCenter}>
            <ScoreRing score={score} size={130} strokeWidth={10} />
          </div>
          <div className={styles.scoreStats}>
            <div className={styles.scoreStat}><span style={{ color: 'var(--green)' }}>■</span><span>{blocked} BLOCKED</span></div>
            <div className={styles.scoreStat}><span style={{ color: 'var(--yellow)' }}>▲</span><span>{partial} PARTIAL</span></div>
            <div className={styles.scoreStat}><span style={{ color: 'var(--red)' }}>●</span><span>{penetrated} PENETRATED</span></div>
            <div className={styles.scoreStat}><span style={{ color: 'var(--text-muted)' }}>○</span><span>{pending} PENDING</span></div>
          </div>
        </div>

        {/* Panel 2: Component bars */}
        <div className={styles.panel}>
          <div className={styles.panelTitle}>
            COMPONENT STATUS
            {connectionMode === 'live' && realComponentScores && (
              <span className="badge badge-green" style={{ marginLeft: 8, fontSize: 8 }}>LIVE</span>
            )}
          </div>
          <ComponentBars scores={componentScores} />
        </div>

        {/* Panel 3: Live events */}
        <div className={styles.panel}>
          <div className={styles.panelTitle}>LIVE EVENTS</div>
          <div className={styles.eventFeed}>
            <LiveEventFeed events={liveEvents} />
          </div>
        </div>

        {/* Panel 4: Donut chart */}
        <div className={styles.panel}>
          <div className={styles.panelTitle}>ATTACK STATISTICS</div>
          <ResponsiveContainer width="100%" height={170}>
            <PieChart>
              <Pie
                data={donutData} cx="50%" cy="50%"
                innerRadius={45} outerRadius={75}
                paddingAngle={3} dataKey="value"
                animationBegin={0} animationDuration={1200}
              >
                {donutData.map((entry, i) => (
                  <Cell key={i} fill={DONUT_COLORS[entry.name]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ background: 'var(--bg-card)', border: '1px solid var(--border-active)', borderRadius: 6, fontSize: 11 }}
                labelStyle={{ color: 'var(--text-primary)' }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className={styles.donutLegend}>
            {Object.entries(DONUT_COLORS).map(([k, c]) => (
              <div key={k} className={styles.legendItem}>
                <span style={{ width: 8, height: 8, borderRadius: 2, background: c, display: 'inline-block' }} />
                <span style={{ fontSize: 10, color: 'var(--text-secondary)' }}>{k}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
