import React, { useState, useEffect } from 'react'
import { NODE_POSITIONS, CONNECTIONS } from '../../data/mockData'
import NetworkNode from './NetworkNode'
import AttackBeam from './AttackBeam'

export default function ThreatMap({ runningAttack, lastResult }) {
  const [impactNode, setImpactNode] = useState(null)
  const [impactStatus, setImpactStatus] = useState(null)

  useEffect(() => {
    if (lastResult) {
      setImpactNode(lastResult.target)
      setImpactStatus(lastResult.status)
      const t = setTimeout(() => setImpactNode(null), 1200)
      return () => clearTimeout(t)
    }
  }, [lastResult])

  const W = 780, H = 500

  return (
    <div style={{ position: 'relative', width: '100%', height: H, background: 'var(--bg-card)', borderRadius: 8, overflow: 'hidden', border: '1px solid var(--border-base)' }}>
      <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} style={{ position: 'absolute', inset: 0 }}>
        <defs>
          {/* Grid pattern */}
          <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
            <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1a2744" strokeWidth="0.5" />
          </pattern>
          {/* Radial glow */}
          <radialGradient id="centerGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#00d4ff" stopOpacity="0.04" />
            <stop offset="100%" stopColor="#00d4ff" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Background */}
        <rect width={W} height={H} fill="url(#grid)" />
        <rect width={W} height={H} fill="url(#centerGlow)" />

        {/* Connection lines */}
        {CONNECTIONS.map((conn, i) => {
          const from = NODE_POSITIONS[conn.from]
          const to = NODE_POSITIONS[conn.to]
          if (!from || !to) return null
          return (
            <line key={i}
              x1={from.x} y1={from.y} x2={to.x} y2={to.y}
              stroke={conn.isAttackPath ? 'rgba(255,61,61,0.25)' : '#1e3a6e'}
              strokeWidth={conn.isAttackPath ? 1.5 : 1}
              strokeDasharray={conn.isAttackPath ? '5 3' : 'none'}
            />
          )
        })}

        {/* Attack beams */}
        {runningAttack && CONNECTIONS.filter(c => c.isAttackPath).map((conn, i) => {
          const from = NODE_POSITIONS[conn.from]
          const to = NODE_POSITIONS[conn.to]
          if (!from || !to) return null
          return <AttackBeam key={i} x1={from.x} y1={from.y} x2={to.x} y2={to.y} />
        })}

        {/* Impact rings */}
        {impactNode && (() => {
          const pos = NODE_POSITIONS[impactNode]
          if (!pos) return null
          const color = impactStatus === 'BLOCKED' ? '#00ff88' : '#ff3d3d'
          return (
            <>
              <circle cx={pos.x} cy={pos.y} r={40} fill="none" stroke={color} strokeWidth={2} opacity={0.8}>
                <animate attributeName="r" from="40" to="75" dur="0.8s" fill="freeze" />
                <animate attributeName="opacity" from="0.8" to="0" dur="0.8s" fill="freeze" />
              </circle>
            </>
          )
        })()}
      {/* Nodes (SVG overlaid) */}
      {Object.entries(NODE_POSITIONS).map(([id, pos]) => {
        const nodeKey = id.replace('chrono-', '')
        const targetComp = runningAttack?.target_component ?? ''
        const isTarget = targetComp !== 'all' && targetComp !== '' &&
          (nodeKey === targetComp ||
           (targetComp === 'enclave' && nodeKey === 'enclave') ||
           (targetComp === 'vault'   && nodeKey === 'vault'))
        return (
          <NetworkNode
            key={id}
            id={id}
            pos={pos}
            isAttacker={id === 'kali-attacker'}
            isTarget={isTarget}
            status={id === 'kali-attacker' ? 'attacker' : 'healthy'}
          />
        )
      })}
      </svg>

      {/* Legend */}
      <div style={{
        position: 'absolute', bottom: 10, left: 10,
        display: 'flex', gap: 12, fontSize: 10,
        fontFamily: 'var(--font-mono)', color: 'var(--text-muted)'
      }}>
        <span style={{ color: 'var(--cyan)' }}>─── INTERNAL</span>
        <span style={{ color: 'rgba(255,61,61,0.6)' }}>- - ATTACK PATH</span>
      </div>
    </div>
  )
}
