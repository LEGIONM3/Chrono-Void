import React from 'react'

export default function NetworkNode({ id, pos, isAttacker, isTarget, status }) {
  const r = isAttacker ? 34 : 28
  const ringColor = isAttacker ? '#ff3d3d' : isTarget ? '#ff3d3d' : '#00d4ff'
  const labelColor = isAttacker ? '#ff3d3d' : 'var(--text-secondary)'

  return (
    <g transform={`translate(${pos.x}, ${pos.y})`} style={{ pointerEvents: 'none', userSelect: 'none' }}>
      {/* Circle */}
      <circle 
        r={r}
        fill={isAttacker ? 'rgba(255,61,61,0.12)' : 'rgba(0,212,255,0.08)'}
        stroke={ringColor}
        strokeWidth="2"
        style={{
          filter: `drop-shadow(0 0 ${isTarget ? 10 : 5}px ${ringColor}90)`,
          animation: isTarget ? 'pulse 0.8s ease infinite' : 'none',
          transition: 'all 0.3s ease'
        }}
      />
      {/* Icon */}
      <text 
        textAnchor="middle" 
        alignmentBaseline="central" 
        dy="0.1em"
        fontSize={isAttacker ? 22 : 18}
        fill="#ffffff"
      >
        {pos.icon}
      </text>
      {/* Label */}
      <text 
        y={r + 14} 
        textAnchor="middle" 
        fill={labelColor}
        style={{
          fontFamily: 'var(--font-mono)', 
          fontSize: 9, 
          fontWeight: 700, 
          letterSpacing: '0.08em',
          textShadow: isAttacker ? `0 0 8px rgba(255,61,61,0.5)` : 'none'
        }}
      >
        {pos.label}
      </text>
      {/* Port */}
      {pos.port && (
        <text 
          y={r + 26} 
          textAnchor="middle" 
          fill="var(--text-muted)"
          style={{ fontFamily: 'var(--font-mono)', fontSize: 8 }}
        >
          {pos.port}
        </text>
      )}
    </g>
  )
}
