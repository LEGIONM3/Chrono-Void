import React from 'react'
import { getScoreColor } from '../../utils/statusColors'

const COMPONENTS = [
  { key: 'rust_enclave', label: 'Rust Enclave', icon: '🔐', tag: 'PQC' },
  { key: 'gateway',      label: 'Gateway',      icon: '🌐', tag: 'NET' },
  { key: 'ai_pipeline',  label: 'AI Pipeline',  icon: '🤖', tag: 'AI'  },
  { key: 'vector_vault', label: 'Vector Vault',  icon: '📦', tag: 'RAG' },
  { key: 'redis',        label: 'Redis',         icon: '🗄️', tag: 'DB'  },
  { key: 'parser',       label: 'Parser',        icon: '📄', tag: 'SBX' },
]

export default function ComponentBars({ scores }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {COMPONENTS.map(c => {
        const score = scores?.[c.key] ?? 0
        const color = getScoreColor(score)
        return (
          <div key={c.key} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 14 }}>{c.icon}</span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                <span style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 500 }}>{c.label}</span>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, fontWeight: 700, color }}>{score}</span>
                  <span style={{
                    fontSize: 9, padding: '1px 5px', borderRadius: 3,
                    background: `${color}18`, color, border: `1px solid ${color}40`,
                    fontFamily: 'var(--font-mono)', fontWeight: 700
                  }}>{c.tag}</span>
                </div>
              </div>
              <div style={{ height: 5, background: 'var(--border-base)', borderRadius: 3, overflow: 'hidden' }}>
                <div style={{
                  height: '100%', borderRadius: 3,
                  background: `linear-gradient(90deg, ${color}80, ${color})`,
                  width: `${score}%`, transition: 'width 1.2s ease',
                  boxShadow: `0 0 6px ${color}60`
                }} />
              </div>
            </div>
          </div>
        )
      })}
    </div>
  )
}
