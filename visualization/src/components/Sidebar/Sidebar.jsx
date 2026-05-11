import React from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { useScoreCalculator } from '../../hooks/useScoreCalculator'
import styles from './Sidebar.module.css'

const NAV_ITEMS = [
  { id: 'dashboard',    label: 'Dashboard',    icon: '⬡' },
  { id: 'attack-center',label: 'Attack Center', icon: '⚔' },
  { id: 'defense-grid', label: 'Defense Grid',  icon: '🛡' },
  { id: 'system-core',  label: 'System Core',   icon: '⬢' },
  { id: 'system-logs',  label: 'System Logs',   icon: '≡' },
]

const BOTTOM_ITEMS = [
  { id: 'settings', label: 'Settings', icon: '⚙' },
]

export default function Sidebar({ currentPage, onNavigate }) {
  const { attacks, runningAll } = useAttackContext()
  const { score, blocked, pending } = useScoreCalculator(attacks)
  const running = attacks.filter(a => a.status === 'RUNNING').length

  return (
    <aside className={styles.sidebar}>
      {/* Logo */}
      <div className={styles.logoArea}>
        <div className={styles.logoIcon}>⬡</div>
        <div className={styles.logoText}>
          <div className={styles.logoMain}>CHRONO</div>
          <div className={styles.logoSub}>VAULT V3.0</div>
        </div>
      </div>

      {/* Operator Badge */}
      <div className={styles.operatorBadge}>
        <div className={styles.operatorIcon}>👤</div>
        <div className={styles.operatorInfo}>
          <div className={styles.operatorName}>OPERATOR_01</div>
          <div className={styles.operatorRole}>V3.0 SEC-OPS</div>
        </div>
        <div className={`status-dot online`} />
      </div>

      <div className={styles.navDivider} />

      {/* Main Nav */}
      <nav className={styles.nav}>
        {NAV_ITEMS.map(item => {
          const active = currentPage === item.id
          return (
            <button
              key={item.id}
              className={`${styles.navItem} ${active ? styles.active : ''}`}
              onClick={() => onNavigate(item.id)}
            >
              <span className={styles.navIcon}>{item.icon}</span>
              <span className={styles.navLabel}>{item.label}</span>
              {item.id === 'attack-center' && (
                <div className={styles.navBadges}>
                  {pending > 0 && <span className={styles.badgePending}>{pending}</span>}
                  {running > 0 && <span className={styles.badgeRunning}>{running}</span>}
                </div>
              )}
              {item.id === 'defense-grid' && score > 0 && (
                <span className={styles.scoreBadge} style={{ color: score >= 90 ? 'var(--green)' : 'var(--yellow)' }}>
                  {score}
                </span>
              )}
            </button>
          )
        })}
      </nav>

      <div className={styles.spacer} />

      {/* Status Summary */}
      <div className={styles.statusSummary}>
        <div className={styles.statusRow}>
          <span className={styles.statusLabel}>ATTACKS BLOCKED</span>
          <span className={styles.statusValue} style={{ color: 'var(--green)' }}>{blocked}</span>
        </div>
        <div className={styles.statusRow}>
          <span className={styles.statusLabel}>SECURITY SCORE</span>
          <span className={styles.statusValue} style={{ color: score >= 90 ? 'var(--green)' : 'var(--yellow)' }}>{score}</span>
        </div>
      </div>

      <div className={styles.navDivider} />

      {/* Bottom Nav */}
      <nav className={styles.bottomNav}>
        {BOTTOM_ITEMS.map(item => (
          <button
            key={item.id}
            className={`${styles.navItem} ${currentPage === item.id ? styles.active : ''}`}
            onClick={() => onNavigate(item.id)}
          >
            <span className={styles.navIcon}>{item.icon}</span>
            <span className={styles.navLabel}>{item.label}</span>
          </button>
        ))}
      </nav>

      {/* Version */}
      <div className={styles.version}>
        <span>SYS v3.0.0</span>
        <span className={styles.versionBuild}>BUILD_2024</span>
      </div>
    </aside>
  )
}
