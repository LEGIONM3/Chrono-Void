import React, { createContext, useContext, useReducer, useCallback, useRef, useEffect } from 'react'
import { MOCK_ATTACKS, MOCK_LIVE_EVENTS } from '../data/mockData'
import { useWebSocket } from '../hooks/useWebSocket'
import { useAttackRunner } from '../hooks/useAttackRunner'
import {
  checkTestingApiHealth,
  checkGatewayHealth,
  fetchAttacks,
  fetchResult,
  fetchSummary,
  clearResults as apiClearResults,
  normalizeApiAttack,
  normalizeApiResult,
} from '../hooks/useApi'

const AttackContext = createContext(null)

const MAX_EVENTS = 30

// ── Initial state ─────────────────────────────────────────────

function buildInitialState() {
  return {
    attacks:             MOCK_ATTACKS.map(a => ({ ...a })),
    selectedId:          null,
    runningAll:          false,
    wsStatus:            'disconnected',
    liveEvents:          [...MOCK_LIVE_EVENTS],
    notifications:       [],
    notifId:             0,
    activeTerminalLines: {},
    // Integration fields
    connectionMode:      'offline',    // 'live' | 'offline'
    gatewayStatus:       'unknown',    // 'online' | 'offline' | 'unknown'
    liveStatus:          null,         // from /results/live
    summary:             null,         // from /results/summary
    loadingAttacks:      false,
  }
}

// ── Reducer ───────────────────────────────────────────────────

function reducer(state, action) {
  switch (action.type) {

    // ── WebSocket ───────────────────────────────────────────
    case 'WS_CONNECTED':    return { ...state, wsStatus: 'connected' }
    case 'WS_RECONNECTING': return { ...state, wsStatus: 'reconnecting' }
    case 'WS_DISCONNECTED': return { ...state, wsStatus: 'disconnected' }

    case 'WS_MESSAGE': {
      const msg = action.payload
      if (msg.type === 'terminal_line') {
        const lines = state.activeTerminalLines[msg.attack_id] || []
        return {
          ...state,
          activeTerminalLines: {
            ...state.activeTerminalLines,
            [msg.attack_id]: [...lines, { time: msg.timestamp, content: msg.content, type: msg.line_type }]
          }
        }
      }
      if (msg.type === 'attack_complete') {
        const newEvent = {
          time:   new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
          icon:   msg.status === 'BLOCKED' ? '✓' : msg.status === 'PARTIAL' ? '▲' : '✗',
          text:   `${msg.attack_id} — ${(msg.status || '').toLowerCase()}`,
          status: msg.status,
        }
        return {
          ...state,
          attacks: state.attacks.map(a =>
            a.id === msg.attack_id
              ? { ...a, status: msg.status, duration_ms: msg.duration_ms, defense_triggered: msg.defense_triggered }
              : a
          ),
          liveEvents: [newEvent, ...state.liveEvents].slice(0, MAX_EVENTS),
        }
      }
      // run_complete from testing system
      if (msg.type === 'run_complete') {
        return { ...state, runningAll: false }
      }
      return state
    }

    // ── Connection mode ─────────────────────────────────────
    case 'SET_CONNECTION_MODE': return { ...state, connectionMode: action.mode }
    case 'SET_GATEWAY_STATUS':  return { ...state, gatewayStatus: action.status }

    // ── Attack list from real API ───────────────────────────
    case 'LOAD_ATTACKS_START':  return { ...state, loadingAttacks: true }
    case 'LOAD_ATTACKS': {
      // Preserve activeTerminalLines for any attacks we already know
      return {
        ...state,
        attacks:        action.attacks,
        loadingAttacks: false,
      }
    }
    case 'LOAD_ATTACKS_FAIL':   return { ...state, loadingAttacks: false }

    // ── Patch a single attack with real result data ──────────
    case 'LOAD_RESULT': {
      return {
        ...state,
        attacks: state.attacks.map(a =>
          a.id === action.id ? { ...a, ...action.result } : a
        )
      }
    }

    // ── Live status from polling ────────────────────────────
    case 'SET_LIVE_STATUS': {
      const s = action.payload
      let attacks = state.attacks
      // Mark current_attack_id as RUNNING in the list
      if (s.is_running && s.current_attack_id) {
        attacks = state.attacks.map(a =>
          a.id === s.current_attack_id && a.status !== 'RUNNING'
            ? { ...a, status: 'RUNNING' }
            : a
        )
      }
      // If no longer running, set runningAll false
      return {
        ...state,
        attacks,
        liveStatus: s,
        runningAll: s.is_running ? state.runningAll : false,
      }
    }

    // ── Summary from /results/summary ───────────────────────
    case 'SET_SUMMARY': return { ...state, summary: action.summary }

    // ── Select ──────────────────────────────────────────────
    case 'SELECT_ATTACK': return { ...state, selectedId: action.id }

    // ── Attack lifecycle ────────────────────────────────────
    case 'ATTACK_START': {
      return {
        ...state,
        attacks: state.attacks.map(a =>
          a.id === action.id ? { ...a, status: 'RUNNING', _startedAt: Date.now() } : a
        ),
        selectedId:          action.id,
        activeTerminalLines: { ...state.activeTerminalLines, [action.id]: [] }
      }
    }

    case 'ATTACK_SIMULATE': {
      const attack = state.attacks.find(a => a.id === action.id)
      if (!attack) return state
      return {
        ...state,
        attacks: state.attacks.map(a =>
          a.id === action.id ? { ...a, status: 'RUNNING', _startedAt: Date.now() } : a
        ),
        activeTerminalLines: { ...state.activeTerminalLines, [action.id]: [] }
      }
    }

    case 'ATTACK_COMPLETE': {
      const attack = state.attacks.find(a => a.id === action.id)
      const newEvent = attack ? {
        time:   new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
        icon:   action.status === 'BLOCKED' ? '✓' : action.status === 'PARTIAL' ? '▲' : '✗',
        text:   `${attack.name} — ${action.status.toLowerCase()}`,
        status: action.status
      } : null

      return {
        ...state,
        attacks: state.attacks.map(a =>
          a.id === action.id
            ? { ...a, status: action.status, duration_ms: Date.now() - (a._startedAt || Date.now()), terminal_lines: action.lines || a.terminal_lines }
            : a
        ),
        liveEvents: newEvent ? [newEvent, ...state.liveEvents].slice(0, MAX_EVENTS) : state.liveEvents
      }
    }

    // ── Run all ─────────────────────────────────────────────
    case 'RUN_ALL_START': return { ...state, runningAll: true }
    case 'ABORT_ALL': return {
      ...state, runningAll: false,
      attacks: state.attacks.map(a => a.status === 'RUNNING' ? { ...a, status: 'PENDING' } : a)
    }
    case 'RUN_ALL_DONE': return { ...state, runningAll: false }
    case 'SIMULATE_ALL': return { ...state, runningAll: true }

    // ── Clear results ────────────────────────────────────────
    case 'CLEAR_RESULTS': {
      return {
        ...state,
        attacks: state.attacks.map(a => ({
          ...a,
          status:            'PENDING',
          defense_triggered: null,
          duration_ms:       null,
          terminal_lines:    [],
          defense_response:  null,
          findings:          [],
        })),
        activeTerminalLines: {},
        liveEvents:          [],
        liveStatus:          null,
        summary:             null,
      }
    }

    // ── Notifications ────────────────────────────────────────
    case 'ADD_NOTIFICATION': {
      const id = state.notifId + 1
      return {
        ...state,
        notifId:       id,
        notifications: [...state.notifications, { ...action.notif, id }].slice(-4)
      }
    }
    case 'REMOVE_NOTIFICATION': {
      return { ...state, notifications: state.notifications.filter(n => n.id !== action.id) }
    }

    case 'APPEND_TERMINAL_LINE': {
      const lines = state.activeTerminalLines[action.id] || []
      return {
        ...state,
        activeTerminalLines: { ...state.activeTerminalLines, [action.id]: [...lines, action.line] }
      }
    }

    default: return state
  }
}

// ── Provider ──────────────────────────────────────────────────

export function AttackProvider({ children }) {
  const [state, dispatch] = useReducer(reducer, undefined, buildInitialState)

  // WebSocket (heartbeat-aware)
  useWebSocket(dispatch)

  // Attack runner (connectionMode-aware)
  const runner = useAttackRunner(dispatch, state.connectionMode)

  // ── Boot: determine connection mode + load real data ──────
  useEffect(() => {
    let cancelled = false
    async function init() {
      // Check testing API
      const apiOnline = await checkTestingApiHealth()
      if (cancelled) return

      if (apiOnline) {
        dispatch({ type: 'SET_CONNECTION_MODE', mode: 'live' })
        // Load real attack list
        try {
          dispatch({ type: 'LOAD_ATTACKS_START' })
          const data = await fetchAttacks()
          if (!cancelled) {
            const normalised = data.attacks.map(normalizeApiAttack)
            dispatch({ type: 'LOAD_ATTACKS', attacks: normalised })
            // Also load existing results to pre-populate statuses
            await Promise.allSettled(
              normalised.map(async (atk) => {
                const result = await fetchResult(atk.id)
                if (result && !cancelled) {
                  dispatch({ type: 'LOAD_RESULT', id: atk.id, result: normalizeApiResult(result) })
                }
              })
            )
            // Load summary
            const summary = await fetchSummary()
            if (!cancelled) dispatch({ type: 'SET_SUMMARY', summary })
          }
        } catch {
          if (!cancelled) dispatch({ type: 'LOAD_ATTACKS_FAIL' })
        }
      } else {
        dispatch({ type: 'SET_CONNECTION_MODE', mode: 'offline' })
      }

      // Check security gateway (independent)
      const { online: gwOnline } = await checkGatewayHealth()
      if (!cancelled) {
        dispatch({ type: 'SET_GATEWAY_STATUS', status: gwOnline ? 'online' : 'offline' })
      }
    }
    init()
    return () => { cancelled = true }
  }, [])

  // ── After live mode attack completes: refresh summary + score
  useEffect(() => {
    if (state.connectionMode !== 'live') return
    const completedCount = state.attacks
      .filter(a => a.status !== 'PENDING' && a.status !== 'RUNNING')
      .length

    if (completedCount === 0) return

    let cancelled = false
    async function refreshSummary() {
      try {
        const summary = await fetchSummary()
        if (!cancelled) dispatch({ type: 'SET_SUMMARY', summary })
        // Save previous score to localStorage for delta
        if (summary?.security_score != null) {
          const prev = localStorage.getItem('chrono_prev_score')
          if (prev !== null) {
            localStorage.setItem('chrono_prev_score', summary.security_score)
          } else {
            localStorage.setItem('chrono_prev_score', summary.security_score)
          }
        }
      } catch { /* swallow */ }
    }
    refreshSummary()
    return () => { cancelled = true }
  // Re-run whenever the number of completed attacks changes
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.connectionMode, state.attacks.filter(a => a.status !== 'PENDING' && a.status !== 'RUNNING').length])

  // ── Fetch result after WS attack_complete signals ─────────
  useEffect(() => {
    if (state.connectionMode !== 'live') return
    const justCompleted = state.attacks.filter(a =>
      (a.status === 'BLOCKED' || a.status === 'PARTIAL' || a.status === 'PENETRATED' || a.status === 'ERROR') &&
      !a.defense_response && !a.findings?.length
    )
    justCompleted.forEach(async (atk) => {
      try {
        const result = await fetchResult(atk.id)
        if (result) {
          dispatch({ type: 'LOAD_RESULT', id: atk.id, result: normalizeApiResult(result) })
        }
      } catch { /* swallow */ }
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.attacks.map(a => a.status).join(','), state.connectionMode])

  // ── Simulation engine (offline mode) ─────────────────────
  const simulateAttack = useCallback(async (id) => {
    dispatch({ type: 'ATTACK_START', id })
    const attack = MOCK_ATTACKS.find(a => a.id === id)
    if (!attack) return

    const lines = attack.terminal_lines || []
    for (const line of lines) {
      await new Promise(r => setTimeout(r, 200 + Math.random() * 300))
      dispatch({ type: 'APPEND_TERMINAL_LINE', id, line })
    }

    const finalStatus = attack.status || 'BLOCKED'
    dispatch({ type: 'ATTACK_COMPLETE', id, status: finalStatus, lines })
    dispatch({
      type: 'ADD_NOTIFICATION',
      notif: { status: finalStatus, message: `${attack.name} — ${finalStatus}`, attackId: id }
    })
  }, [])

  const simulateAll = useCallback(async () => {
    dispatch({ type: 'RUN_ALL_START' })
    const pending = MOCK_ATTACKS.filter(() => true)
    for (const attack of pending) {
      await simulateAttack(attack.id)
      await new Promise(r => setTimeout(r, 500))
    }
    dispatch({ type: 'RUN_ALL_DONE' })
  }, [simulateAttack])

  // ── Clear results ─────────────────────────────────────────
  const clearResults = useCallback(async () => {
    if (state.connectionMode === 'live') {
      try { await apiClearResults() } catch { /* swallow */ }
    }
    dispatch({ type: 'CLEAR_RESULTS' })
    dispatch({
      type: 'ADD_NOTIFICATION',
      notif: { status: 'INFO', message: 'All results cleared' }
    })
  }, [state.connectionMode])

  // ── Decide run functions based on connection mode ─────────
  const runAttack = useCallback((id) => {
    if (state.connectionMode === 'live') return runner.triggerAttack(id)
    return simulateAttack(id)
  }, [state.connectionMode, runner, simulateAttack])

  const runAll = useCallback(() => {
    if (state.connectionMode === 'live') return runner.triggerAll()
    return simulateAll()
  }, [state.connectionMode, runner, simulateAll])

  // Terminal lines: show accumulated lines even after completion
  const terminalLines = state.selectedId
    ? (state.activeTerminalLines[state.selectedId] ||
       state.attacks.find(a => a.id === state.selectedId)?.terminal_lines || [])
    : []

  const value = {
    ...state,
    dispatch,
    selectAttack:       (id) => dispatch({ type: 'SELECT_ATTACK', id }),
    runAttack,
    runAll,
    abortAll:           runner.abortAll,
    clearResults,
    removeNotification: (id) => dispatch({ type: 'REMOVE_NOTIFICATION', id }),
    selectedAttack:     state.attacks.find(a => a.id === state.selectedId) || null,
    terminalLines,
    liveStatus:         state.liveStatus,
    summary:            state.summary,
    connectionMode:     state.connectionMode,
    gatewayStatus:      state.gatewayStatus,
  }

  return <AttackContext.Provider value={value}>{children}</AttackContext.Provider>
}

export function useAttackContext() {
  const ctx = useContext(AttackContext)
  if (!ctx) throw new Error('useAttackContext must be inside AttackProvider')
  return ctx
}

