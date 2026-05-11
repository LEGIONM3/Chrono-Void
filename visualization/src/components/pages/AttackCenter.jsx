import React, { useState } from 'react'
import { useAttackContext } from '../../context/AttackContext'
import { useScoreCalculator } from '../../hooks/useScoreCalculator'
import { formatCategory } from '../../utils/formatters'
import { getStatusColor } from '../../utils/statusColors'
import AttackCard from '../AttackCard/AttackCard'
import AttackTerminal from '../AttackTerminal/AttackTerminal'
import DefenseResponse from '../DefenseResponse/DefenseResponse'
import styles from './AttackCenter.module.css'

const CATEGORIES = ['all', 'network', 'gateway', 'ratelimit', 'session', 'prompt_injection', 'crypto', 'container', 'redis', 'rag']

export default function AttackCenter() {
  const { attacks, selectedAttack, selectAttack, runAttack, runAll, abortAll, runningAll, terminalLines, liveStatus, clearResults, connectionMode } = useAttackContext()
  const { score } = useScoreCalculator(attacks)
  const [filter, setFilter] = useState('all')

  const running = attacks.find(a => a.status === 'RUNNING')
  const isAnyRunning = !!running || runningAll

  const filtered = filter === 'all' ? attacks : attacks.filter(a => a.category === filter)

  const activeAttack = selectedAttack
  const isSelectedRunning = activeAttack?.status === 'RUNNING'
  // Show lines even after completion (terminalLines now always returns accumulated)
  const activeLines = terminalLines

  // Live status ticker data
  const currentAtkName = liveStatus?.current_attack_name ?? ''
  const queueCount     = liveStatus?.queue?.length ?? 0
  const progress       = liveStatus?.progress_percent ?? 0
  const atkCompleted   = liveStatus?.attacks_completed ?? 0
  const atkTotal       = liveStatus?.attacks_total ?? attacks.length

  return (
    <div className={styles.layout}>
      {/* Column A — Attack Selector */}
      <div className={styles.colA}>
        <div className={styles.colHeader}>
          <span className={styles.colTitle}>ATTACK MODULES</span>
          <span className={`badge badge-grey`}>{attacks.length}</span>
        </div>

        {/* Run All / Abort */}
        <div className={styles.globalActions}>
          {!runningAll ? (
            <button
              className={`btn btn-cyan ${styles.runAllBtn} ${isAnyRunning ? styles.runningBorder : ''}`}
              onClick={runAll}
              disabled={isAnyRunning}
            >
              {isAnyRunning ? <><span className="spinner" />RUNNING...</> : <>&#9654; RUN ALL ATTACKS</>}
            </button>
          ) : (
            <button className={`btn btn-red ${styles.runAllBtn}`} onClick={abortAll}>
              &#9632; ABORT ALL
            </button>
          )}
          <button
            className="btn btn-ghost"
            style={{ fontSize: 10, marginLeft: 6 }}
            onClick={clearResults}
            disabled={isAnyRunning}
            title="Clear all results and reset to PENDING"
          >
            &#10006; CLEAR
          </button>
        </div>

        {/* Live run progress ticker */}
        {runningAll && (
          <div style={{ padding: '6px 0 2px', borderBottom: '1px solid var(--border)', marginBottom: 6 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginBottom: 4 }}>
              <span style={{ color: 'var(--cyan)' }}>⚡ {currentAtkName || 'Initializing...'}</span>
              <span>{atkCompleted}/{atkTotal} &nbsp;|&nbsp; {Math.round(progress)}%</span>
            </div>
            <div style={{ height: 2, background: 'var(--bg-card)', borderRadius: 1, overflow: 'hidden' }}>
              <div style={{ height: '100%', width: `${progress}%`, background: 'var(--cyan)', transition: 'width 0.4s ease', borderRadius: 1 }} />
            </div>
            {queueCount > 0 && (
              <div style={{ marginTop: 3, fontSize: 9, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                QUEUE: {queueCount} remaining
              </div>
            )}
          </div>
        )}

        {/* Category filters */}
        <div className={styles.catFilters}>
          {CATEGORIES.map(cat => (
            <button
              key={cat}
              className={`${styles.catBtn} ${filter === cat ? styles.catActive : ''}`}
              onClick={() => setFilter(cat)}
            >
              {cat === 'all' ? 'ALL' : formatCategory(cat)}
            </button>
          ))}
        </div>

        {/* Attack cards */}
        <div className={styles.cardList}>
          {filtered.map(attack => (
            <AttackCard
              key={attack.id}
              attack={attack}
              isSelected={selectedAttack?.id === attack.id}
              onSelect={selectAttack}
              onRun={runAttack}
              isRunning={isAnyRunning && attack.status !== 'RUNNING'}
            />
          ))}
        </div>
      </div>

      {/* Column B — Terminal */}
      <div className={styles.colB}>
        <div className={styles.colHeader}>
          <span className={styles.colTitle}>ATTACK EXECUTION // LIVE OUTPUT</span>
          {activeAttack && (
            <span
              className={`badge`}
              style={{
                background: `${getStatusColor(activeAttack.status)}20`,
                borderColor: `${getStatusColor(activeAttack.status)}50`,
                color: getStatusColor(activeAttack.status)
              }}
            >
              ● {activeAttack.status}
            </span>
          )}
        </div>

        {/* Info bar */}
        {activeAttack && (
          <div className={styles.infoBar}>
            <span className={styles.infoId}>{activeAttack.id}</span>
            <span className={styles.infoDash}>—</span>
            <span className={styles.infoName}>{activeAttack.name}</span>
            <div className={styles.infoRight}>
              <span className={styles.infoMeta}>Tool: {activeAttack.tool}</span>
              <span className={styles.infoMeta}>CVSS: {activeAttack.cvss_score}</span>
            </div>
          </div>
        )}

        <div className={styles.terminalWrap}>
          <AttackTerminal
            attack={activeAttack}
            lines={activeLines}
            isRunning={isSelectedRunning}
          />
        </div>
      </div>

      {/* Column C — Defense Response */}
      <div className={styles.colC}>
        <div className={styles.colHeader}>
          <span className={styles.colTitle}>SYSTEM DEFENSE RESPONSE</span>
        </div>
        <div className={styles.defenseWrap}>
          <DefenseResponse attack={activeAttack} isRunning={isSelectedRunning} />
        </div>
      </div>
    </div>
  )
}
