import React from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { useScoreCalculator } from '../../hooks/useScoreCalculator'
import styles from './TopBar.module.css'

export default function TopBar({ currentPage }) {
  const { wsStatus, attacks, runningAll, connectionMode, gatewayStatus } = useAttackContext()
  const { score } = useScoreCalculator(attacks)
  const runningAttack = attacks.find(a => a.status === 'RUNNING')

  const wsLabel = wsStatus === 'connected' ? 'LIVE' : wsStatus === 'reconnecting' ? 'SYNC...' : 'OFFLINE'
  const wsDot   = wsStatus === 'connected' ? 'online' : wsStatus === 'reconnecting' ? 'warning' : 'offline'

  const gwDot   = gatewayStatus === 'online' ? 'online' : gatewayStatus === 'offline' ? 'offline' : 'warning'
  const gwLabel = gatewayStatus === 'online' ? 'GW LIVE' : gatewayStatus === 'offline' ? 'GW DOWN' : 'GW CHECK'

  const isLive = connectionMode === 'live'

  return (
    <header className={styles.topbar}>
      <div className={styles.left}>
        <span className={styles.pagePath}>
          <span className={styles.pathRoot}>CHRONO-VAULT</span>
          <span className={styles.pathSep}> // </span>
          <span className={styles.pageName}>{currentPage?.toUpperCase() || 'DASHBOARD'}</span>
        </span>
        {/* Connection mode badge */}
        <span
          className="badge"
          style={{
            marginLeft: 10,
            fontSize: 9,
            background: isLive ? 'rgba(0,255,136,0.12)' : 'rgba(255,184,0,0.12)',
            borderColor: isLive ? 'rgba(0,255,136,0.4)' : 'rgba(255,184,0,0.4)',
            color: isLive ? 'var(--green)' : 'var(--yellow)',
          }}
        >
          {isLive ? '⚡ LIVE API' : '◌ OFFLINE MODE'}
        </span>
      </div>

      <div className={styles.center}>
        {(runningAttack || runningAll) ? (
          <div className={styles.attackBanner}>
            <span className={styles.attackDot} />
            <span className={styles.attackText}>ATTACK IN PROGRESS</span>
            {runningAttack && <span className={styles.attackName}>{runningAttack.name}</span>}
          </div>
        ) : score >= 90 ? (
          <div className={styles.secureBanner}>
            <span className={styles.secureIcon}>🛡</span>
            <span className={styles.secureText}>ALL SYSTEMS SECURE</span>
          </div>
        ) : null}
      </div>

      <div className={styles.right}>
        {/* Testing API status */}
        <div className={styles.wsStatus}>
          <span className={`status-dot ${wsDot}`} />
          <span className={styles.wsLabel}>{wsLabel}</span>
        </div>
        <div className={styles.divider} />
        {/* Security Gateway status */}
        <div className={styles.wsStatus}>
          <span className={`status-dot ${gwDot}`} />
          <span className={styles.wsLabel} style={{ fontSize: 9 }}>{gwLabel}</span>
        </div>
        <div className={styles.divider} />
        <div className={styles.sysStatus}>
          <span className={styles.sysLabel}>SYS_STATUS</span>
          <span className={styles.sysValue} style={{ color: score >= 90 ? 'var(--green)' : score >= 70 ? 'var(--yellow)' : 'var(--red)' }}>
            {score >= 90 ? 'NOMINAL' : score >= 70 ? 'ALERT' : 'CRITICAL'}
          </span>
        </div>
        <div className={styles.iconRow}>
          <button className={styles.iconBtn} title="Alerts">🔔</button>
          <button className={styles.iconBtn} title="Settings">⚙</button>
        </div>
      </div>
    </header>
  )
}

