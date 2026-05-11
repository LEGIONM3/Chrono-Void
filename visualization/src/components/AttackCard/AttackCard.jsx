import React from 'react'
import { getCvssBadgeClass, getStatusColor, getStatusBadgeClass } from '../../utils/statusColors'
import { formatDuration, formatCvss, formatCategory } from '../../utils/formatters'
import styles from './AttackCard.module.css'

const STATUS_ICON = {
  PENDING:    <span style={{ color: '#3d5080' }}>○</span>,
  RUNNING:    <span style={{ color: 'var(--cyan)', display: 'inline-block', animation: 'spin 1s linear infinite' }}>◉</span>,
  BLOCKED:    <span style={{ color: 'var(--green)' }}>✓</span>,
  PARTIAL:    <span style={{ color: 'var(--yellow)' }}>◑</span>,
  PENETRATED: <span style={{ color: 'var(--red)', animation: 'pulse 0.8s ease infinite', display: 'inline-block' }}>✗</span>,
  ERROR:      <span style={{ color: 'var(--orange)' }}>!</span>,
}

export default function AttackCard({ attack, isSelected, onSelect, onRun, isRunning }) {
  const borderColor = getStatusColor(attack.status)
  const isActive = attack.status === 'RUNNING'

  return (
    <div
      className={`${styles.card} ${isSelected ? styles.selected : ''} ${isActive ? styles.running : ''}`}
      style={{ borderLeftColor: borderColor }}
      onClick={() => onSelect(attack.id)}
    >
      {/* Top row */}
      <div className={styles.topRow}>
        <div className={styles.topLeft}>
          <span className={styles.statusIcon}>{STATUS_ICON[attack.status] || STATUS_ICON.PENDING}</span>
          <span className={styles.name}>{attack.name}</span>
        </div>
        <span className={`badge ${getCvssBadgeClass(attack.cvss_score)}`}>
          CVSS {formatCvss(attack.cvss_score)}
        </span>
      </div>

      {/* Meta */}
      <div className={styles.meta}>
        <span className={styles.metaItem}>{attack.mitre_id}</span>
        <span className={styles.metaDot}>·</span>
        <span className={styles.metaItem}>Tool: {attack.tool}</span>
        <span className={styles.metaDot}>·</span>
        <span className={`badge badge-grey`} style={{ fontSize: 9 }}>{formatCategory(attack.category)}</span>
      </div>

      <div className={styles.target}>Target: {attack.target_component}</div>

      {/* Divider */}
      <div className={styles.divider} />

      {/* Description */}
      <div className={styles.description}>{attack.description}</div>

      <div className={styles.divider} />

      {/* Action row */}
      <div className={styles.actions}>
        <button
          className={`btn ${isActive ? 'btn-ghost' : 'btn-cyan'} ${styles.triggerBtn}`}
          onClick={e => { e.stopPropagation(); onRun(attack.id) }}
          disabled={isActive || isRunning}
        >
          {isActive ? (
            <><span className="spinner" />RUNNING...</>
          ) : (
            <>▶ TRIGGER</>
          )}
        </button>
        {attack.status !== 'PENDING' && attack.duration_ms && (
          <span className={styles.duration} style={{ color: borderColor }}>
            {formatDuration(attack.duration_ms)}
          </span>
        )}
        <button
          className={`btn btn-ghost ${styles.detailBtn}`}
          onClick={e => { e.stopPropagation(); onSelect(attack.id) }}
        >↗ DETAILS</button>
      </div>

      {/* Penetrated glow overlay */}
      {attack.status === 'PENETRATED' && <div className={styles.breachOverlay} />}
    </div>
  )
}
