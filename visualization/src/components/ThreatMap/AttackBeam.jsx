import React from 'react'

export default function AttackBeam({ x1, y1, x2, y2 }) {
  return (
    <line
      x1={x1} y1={y1} x2={x2} y2={y2}
      stroke="#ff3d3d" strokeWidth={2.5}
      strokeDasharray="8 4"
      strokeLinecap="round"
      style={{
        animation: 'dashOffset 0.4s linear infinite',
        filter: 'drop-shadow(0 0 4px rgba(255,61,61,0.6))'
      }}
    />
  )
}
