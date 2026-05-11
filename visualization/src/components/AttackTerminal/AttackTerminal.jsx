import React, { useEffect, useRef } from 'react'
import { getTerminalLineColor } from '../../utils/statusColors'
import styles from './AttackTerminal.module.css'

export default function AttackTerminal({ attack, lines = [], isRunning }) {
  const bottomRef = useRef(null)
  const containerRef = useRef(null)
  const paused = useRef(false)

  useEffect(() => {
    if (!paused.current && bottomRef.current) {
      bottomRef.current.scrollIntoView({ behavior: 'smooth' })
    }
  }, [lines])

  const displayLines = lines.length > 0 ? lines : (attack?.terminal_lines || [])

  return (
    <div className={styles.terminal}>
      {/* Terminal chrome */}
      <div className={styles.header}>
        <div className={styles.dots}>
          <span className={styles.dot} style={{ background: '#ff5f57' }} />
          <span className={styles.dot} style={{ background: '#ffbd2e' }} />
          <span className={styles.dot} style={{ background: '#28ca41' }} />
        </div>
        <span className={styles.headerTitle}>
          KALI-ATTACKER // {attack?.id || 'IDLE'}
        </span>
        <div className={styles.headerActions}>
          <button className={styles.actionBtn} onClick={() => { paused.current = !paused.current }} title="Pause scroll">⏸</button>
          <button className={styles.actionBtn} title="Clear">✕</button>
        </div>
      </div>

      {/* Lines */}
      <div className={styles.body} ref={containerRef}>
        {displayLines.length === 0 ? (
          <div className={styles.placeholder}>
            <span style={{ color: 'var(--text-muted)' }}>// Awaiting attack trigger...</span>
          </div>
        ) : (
          displayLines.map((line, i) => {
            const color = getTerminalLineColor(line.type)
            const isCmd = line.type === 'command'
            return (
              <div key={i} className={styles.line}>
                <span className={styles.timestamp}>[{line.time || '00:00.000'}]</span>
                <span
                  className={styles.content}
                  style={{ color, fontWeight: isCmd ? 600 : 400 }}
                >
                  {line.content}
                </span>
              </div>
            )
          })
        )}
        {isRunning && (
          <div className={styles.line}>
            <span className={styles.timestamp}>[running]</span>
            <span className={styles.content} style={{ color: 'var(--green)' }}>
              █<span className="cursor-blink" />
            </span>
          </div>
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  )
}
