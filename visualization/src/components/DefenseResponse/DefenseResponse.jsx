import React from 'react'
import { getStatusColor, getSeverityBadgeClass } from '../../utils/statusColors'
import styles from './DefenseResponse.module.css'

const STATUS_ICON = { BLOCKED: '🛡', PARTIAL: '◑', PENETRATED: '⚠', ERROR: '💥', RUNNING: '⚙' }
const STATUS_TITLE = {
  BLOCKED: 'DEFENSE ACTIVATED',
  PARTIAL: 'PARTIAL DEFENSE',
  PENETRATED: 'BREACH DETECTED',
  ERROR: 'ERROR',
  RUNNING: 'ANALYZING THREAT...'
}

export default function DefenseResponse({ attack, isRunning }) {
  if (!attack) {
    return (
      <div className={styles.placeholder}>
        <div className={styles.placeholderIcon}>🛡</div>
        <div className={styles.placeholderText}>TRIGGER AN ATTACK</div>
        <div className={styles.placeholderSub}>to see Chrono-Vault defense response</div>
      </div>
    )
  }

  if (isRunning) {
    return (
      <div className={styles.analyzing}>
        <div className={styles.spinner} />
        <div className={styles.analyzingText}>ANALYZING THREAT...</div>
        <div className={styles.analyzingTarget}>Target: {attack.target_component}</div>
        <div className={styles.monitorRow}>
          <span className={styles.monitorDot} />
          <span>Monitoring defense layers...</span>
        </div>
      </div>
    )
  }

  const dr = attack.defense_response
  if (!dr) {
    return (
      <div className={styles.placeholder}>
        <div className={styles.placeholderIcon}>○</div>
        <div className={styles.placeholderText}>PENDING</div>
        <div className={styles.placeholderSub}>Run this attack to see defense response</div>
      </div>
    )
  }

  const statusColor = getStatusColor(dr.status)
  const icon = STATUS_ICON[dr.status] || '?'
  const title = STATUS_TITLE[dr.status] || dr.status

  return (
    <div className={styles.card} style={{ borderColor: statusColor, boxShadow: `0 0 16px ${statusColor}30` }}>
      {/* Header */}
      <div className={styles.cardHeader} style={{ borderBottomColor: `${statusColor}40` }}>
        <span className={styles.statusIcon}>{icon}</span>
        <span className={styles.statusTitle} style={{ color: statusColor }}>{title}</span>
      </div>

      {/* Details grid */}
      <div className={styles.detailsGrid}>
        <div className={styles.detailRow}>
          <span className={styles.detailKey}>STATUS</span>
          <span className={styles.detailVal} style={{ color: statusColor }}>
            {dr.status === 'BLOCKED' ? '✓ ATTACK BLOCKED' : dr.status === 'PARTIAL' ? '◑ PARTIALLY BLOCKED' : '✗ BREACH'}
          </span>
        </div>
        <div className={styles.detailRow}>
          <span className={styles.detailKey}>COMPONENT</span>
          <span className={styles.detailVal}>{dr.component}</span>
        </div>
        <div className={styles.detailRow}>
          <span className={styles.detailKey}>DEFENSE</span>
          <span className={styles.detailVal}>{dr.action}</span>
        </div>
        <div className={styles.detailRow}>
          <span className={styles.detailKey}>RULE</span>
          <span className={styles.detailVal} style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>{dr.rule}</span>
        </div>
      </div>

      <div className={styles.divider} />

      {/* Security property */}
      <div className={styles.section}>
        <div className={styles.sectionLabel}>SECURITY PROPERTY</div>
        <div className={styles.sectionVal}>{dr.security_property}</div>
      </div>
      <div className={styles.section}>
        <div className={styles.sectionLabel}>MITRE MITIGATION</div>
        <div className={styles.sectionVal}>{dr.mitre_mitigation}</div>
      </div>

      {/* Confidence bar */}
      <div className={styles.section}>
        <div className={styles.sectionLabel}>CONFIDENCE</div>
        <div className={styles.confRow}>
          <div className={styles.confBar}>
            <div className={styles.confFill} style={{ width: `${dr.confidence}%`, background: statusColor }} />
          </div>
          <span className={styles.confPct} style={{ color: statusColor }}>{dr.confidence}%</span>
        </div>
      </div>

      <div className={styles.divider} />

      {/* Defense log */}
      <div className={styles.sectionLabel}>DEFENSE LOG</div>
      <div className={styles.logArea}>
        {(dr.raw_log || []).map((l, i) => (
          <div key={i} className={styles.logLine}>
            <span style={{ color: statusColor }}>{'>'}</span>
            <span>{l}</span>
          </div>
        ))}
      </div>

      {/* Findings */}
      {attack.findings?.length > 0 && (
        <>
          <div className={styles.divider} />
          <div className={styles.sectionLabel}>FINDINGS ({attack.findings.length})</div>
          <div className={styles.findings}>
            {attack.findings.map((f, i) => (
              <div key={i} className={styles.finding}>
                <div className={styles.findingHeader}>
                  <span className={`badge ${getSeverityBadgeClass(f.severity)}`}>{f.severity}</span>
                  <span className={styles.findingTitle}>{f.title}</span>
                </div>
                <div className={styles.findingDesc}>{f.description}</div>
                {f.remediation && f.remediation !== 'No action required' && (
                  <div className={styles.findingRemediation}>FIX: {f.remediation}</div>
                )}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
