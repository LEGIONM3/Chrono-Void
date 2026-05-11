import React, { useEffect, useState } from 'react'
import { useAttackContext } from '../../context/AttackContext'

const STATUS_STYLES = {
  BLOCKED:    { bg: 'rgba(0,255,136,0.1)', border: 'rgba(0,255,136,0.4)', color: '#00ff88', icon: '✓' },
  PARTIAL:    { bg: 'rgba(255,184,0,0.1)', border: 'rgba(255,184,0,0.4)', color: '#ffb800', icon: '◑' },
  PENETRATED: { bg: 'rgba(255,61,61,0.12)', border: 'rgba(255,61,61,0.5)', color: '#ff3d3d', icon: '✗' },
  RUNNING:    { bg: 'rgba(0,212,255,0.08)', border: 'rgba(0,212,255,0.3)', color: '#00d4ff', icon: '◉' },
  ERROR:      { bg: 'rgba(255,107,0,0.1)', border: 'rgba(255,107,0,0.4)', color: '#ff6b00', icon: '!' },
}

function Toast({ notif, onDismiss }) {
  useEffect(() => {
    const isPenetrated = notif.status === 'PENETRATED'
    const timer = setTimeout(() => onDismiss(notif.id), isPenetrated ? 7000 : 4000)
    return () => clearTimeout(timer)
  }, [notif, onDismiss])

  const s = STATUS_STYLES[notif.status] || STATUS_STYLES.BLOCKED
  return (
    <div
      style={{
        background: s.bg, border: `1px solid ${s.border}`,
        borderRadius: 8, padding: '10px 14px',
        display: 'flex', alignItems: 'center', gap: 10,
        animation: 'slideInRight 0.3s ease',
        backdropFilter: 'blur(8px)',
        boxShadow: `0 4px 20px ${s.border}`,
        cursor: 'pointer',
        maxWidth: 320, minWidth: 240,
      }}
      onClick={() => onDismiss(notif.id)}
    >
      <span style={{ color: s.color, fontSize: 16, flexShrink: 0 }}>{s.icon}</span>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.1em', color: s.color, marginBottom: 1 }}>
          ATTACK {notif.status}
        </div>
        <div style={{ fontSize: 11, color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {notif.message}
        </div>
      </div>
      <button
        onClick={e => { e.stopPropagation(); onDismiss(notif.id) }}
        style={{ background: 'none', border: 'none', color: s.color, cursor: 'pointer', fontSize: 14, opacity: 0.6, padding: 2 }}
      >✕</button>
    </div>
  )
}

export default function ToastContainer() {
  const { notifications, removeNotification } = useAttackContext()

  return (
    <div style={{
      position: 'fixed', top: 70, right: 20, zIndex: 9999,
      display: 'flex', flexDirection: 'column', gap: 8,
      pointerEvents: 'none',
    }}>
      {notifications.map(n => (
        <div key={n.id} style={{ pointerEvents: 'auto' }}>
          <Toast notif={n} onDismiss={removeNotification} />
        </div>
      ))}
    </div>
  )
}
