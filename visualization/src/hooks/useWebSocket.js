import { useEffect, useRef, useCallback } from 'react'

const WS_URL       = 'ws://localhost:9001/ws/live'
const HEARTBEAT_MS = 15_000   // ping every 15s
const MAX_BACKOFF  = 10_000   // cap reconnect delay at 10s

export function useWebSocket(dispatch) {
  const ws          = useRef(null)
  const retryCount  = useRef(0)
  const retryTimer  = useRef(null)
  const heartbeat   = useRef(null)
  const mounted     = useRef(true)
  const lastPong    = useRef(null)   // exposed so context can check staleness

  // ── Heartbeat helpers ─────────────────────────────────────
  const stopHeartbeat = useCallback(() => {
    clearInterval(heartbeat.current)
    heartbeat.current = null
  }, [])

  const startHeartbeat = useCallback(() => {
    stopHeartbeat()
    heartbeat.current = setInterval(() => {
      const socket = ws.current
      if (socket && socket.readyState === WebSocket.OPEN) {
        try { socket.send('ping') } catch { /* ignore */ }
      }
    }, HEARTBEAT_MS)
  }, [stopHeartbeat])

  // ── Main connect logic ────────────────────────────────────
  const connect = useCallback(() => {
    if (!mounted.current) return
    try {
      const socket = new WebSocket(WS_URL)
      ws.current = socket

      socket.onopen = () => {
        retryCount.current = 0
        lastPong.current   = Date.now()
        dispatch({ type: 'WS_CONNECTED' })
        startHeartbeat()
      }

      socket.onmessage = (evt) => {
        // Handle pong reply
        if (evt.data === 'pong') {
          lastPong.current = Date.now()
          return
        }
        try {
          const msg = JSON.parse(evt.data)
          dispatch({ type: 'WS_MESSAGE', payload: msg })
        } catch { /* ignore malformed */ }
      }

      socket.onclose = () => {
        if (!mounted.current) return
        stopHeartbeat()
        dispatch({ type: 'WS_DISCONNECTED' })
        const delay = Math.min(1000 * Math.pow(2, retryCount.current), MAX_BACKOFF)
        retryCount.current++
        dispatch({ type: 'WS_RECONNECTING' })
        retryTimer.current = setTimeout(connect, delay)
      }

      socket.onerror = () => {
        stopHeartbeat()
        dispatch({ type: 'WS_DISCONNECTED' })
      }
    } catch {
      dispatch({ type: 'WS_DISCONNECTED' })
    }
  }, [dispatch, startHeartbeat, stopHeartbeat])

  useEffect(() => {
    mounted.current = true
    connect()
    return () => {
      mounted.current = false
      clearTimeout(retryTimer.current)
      stopHeartbeat()
      ws.current?.close()
    }
  }, [connect, stopHeartbeat])

  return { ws, lastPong }
}
