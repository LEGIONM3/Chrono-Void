import React, { useEffect, useRef, useState } from 'react'

export default function LiveEventFeed({ events = [] }) {
  const [visible, setVisible] = useState(events)
  const prevLen = useRef(events.length)

  useEffect(() => {
    if (events.length !== prevLen.current) {
      prevLen.current = events.length
      setVisible(events.slice(0, 15))
    } else {
      setVisible(events.slice(0, 15))
    }
  }, [events])

  const getColor = (status) => {
    if (status === 'BLOCKED') return 'var(--green)'
    if (status === 'PARTIAL') return 'var(--yellow)'
    if (status === 'PENETRATED') return 'var(--red)'
    return 'var(--text-secondary)'
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 1, overflow: 'hidden' }}>
      {visible.map((evt, i) => (
        <div
          key={i}
          style={{
            display: 'flex', alignItems: 'center', gap: 8,
            padding: '5px 8px', borderRadius: 4,
            background: i === 0 ? 'rgba(255,255,255,0.03)' : 'transparent',
            animation: i === 0 ? 'slideInTop 0.3s ease' : 'none',
            borderLeft: `2px solid ${getColor(evt.status)}30`,
          }}
        >
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--text-muted)', width: 32, flexShrink: 0 }}>{evt.time}</span>
          <span style={{ color: getColor(evt.status), fontSize: 12, flexShrink: 0 }}>{evt.icon}</span>
          <span style={{ fontSize: 11, color: getColor(evt.status), flex: 1, opacity: i === 0 ? 1 : 0.75 }}>{evt.text}</span>
        </div>
      ))}
      {visible.length === 0 && (
        <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: 11, padding: '20px 0' }}>
          No events yet
        </div>
      )}
    </div>
  )
}
