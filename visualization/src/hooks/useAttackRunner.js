import { useCallback, useRef, useState, useEffect } from 'react'
import {
  runAttack     as apiRunAttack,
  runAllAttacks as apiRunAll,
  runAttackCategory as apiRunCategory,
  fetchLiveStatus,
} from './useApi'

const POLL_INTERVAL_MS = 2000   // poll /results/live every 2s during a run

export function useAttackRunner(dispatch, connectionMode) {
  const abortRef    = useRef(false)
  const pollTimer   = useRef(null)
  const [liveStatus, setLiveStatus] = useState(null)

  // ── Live-status polling ───────────────────────────────────
  const stopPoll = useCallback(() => {
    clearInterval(pollTimer.current)
    pollTimer.current = null
  }, [])

  const startPoll = useCallback(() => {
    stopPoll()
    pollTimer.current = setInterval(async () => {
      try {
        const status = await fetchLiveStatus()
        setLiveStatus(status)
        // Push progress into context so TopBar / AttackCenter can react
        dispatch({ type: 'SET_LIVE_STATUS', payload: status })
        if (!status.is_running) stopPoll()
      } catch {
        stopPoll()
      }
    }, POLL_INTERVAL_MS)
  }, [dispatch, stopPoll])

  // Stop polling when unmounted
  useEffect(() => () => stopPoll(), [stopPoll])

  // ── Single attack ─────────────────────────────────────────
  const triggerAttack = useCallback(async (id) => {
    dispatch({ type: 'ATTACK_START', id })
    abortRef.current = false

    if (connectionMode === 'live') {
      try {
        await apiRunAttack(id)
        startPoll()
        return
      } catch (err) {
        // API rejected (409 conflict, etc.) — surface error but don't simulate
        dispatch({
          type: 'ADD_NOTIFICATION',
          notif: { status: 'ERROR', message: `API error: ${err.message}`, attackId: id }
        })
        dispatch({ type: 'ATTACK_COMPLETE', id, status: 'ERROR', lines: [] })
        return
      }
    }

    // Offline / mock mode
    dispatch({ type: 'ATTACK_SIMULATE', id })
  }, [dispatch, connectionMode, startPoll])

  // ── Run all ───────────────────────────────────────────────
  const triggerAll = useCallback(async () => {
    dispatch({ type: 'RUN_ALL_START' })
    abortRef.current = false

    if (connectionMode === 'live') {
      try {
        await apiRunAll()
        startPoll()
        return
      } catch (err) {
        dispatch({
          type: 'ADD_NOTIFICATION',
          notif: { status: 'ERROR', message: `Run-all error: ${err.message}` }
        })
        dispatch({ type: 'RUN_ALL_DONE' })
        return
      }
    }

    // Offline mode — fall through to simulation in context
    dispatch({ type: 'SIMULATE_ALL' })
  }, [dispatch, connectionMode, startPoll])

  // ── Run by category ───────────────────────────────────────
  const triggerCategory = useCallback(async (cat) => {
    if (connectionMode === 'live') {
      try {
        await apiRunCategory(cat)
        startPoll()
        return
      } catch (err) {
        dispatch({
          type: 'ADD_NOTIFICATION',
          notif: { status: 'ERROR', message: `Category run error: ${err.message}` }
        })
      }
      return
    }
    // Offline fallback: simulate all (no category filter in mock mode)
    dispatch({ type: 'RUN_ALL_START' })
    dispatch({ type: 'SIMULATE_ALL' })
  }, [dispatch, connectionMode, startPoll])

  // ── Abort ─────────────────────────────────────────────────
  const abortAll = useCallback(() => {
    abortRef.current = true
    stopPoll()
    dispatch({ type: 'ABORT_ALL' })
  }, [dispatch, stopPoll])

  return { triggerAttack, triggerAll, triggerCategory, abortAll, liveStatus }
}
