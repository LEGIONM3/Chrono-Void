import { useMemo } from 'react'
import { calcSecurityScore } from '../utils/formatters'

export function useScoreCalculator(attacks) {
  return useMemo(() => {
    const completed = attacks.filter(a => a.status !== 'PENDING' && a.status !== 'RUNNING')
    const blocked = completed.filter(a => a.status === 'BLOCKED').length
    const partial = completed.filter(a => a.status === 'PARTIAL').length
    const penetrated = completed.filter(a => a.status === 'PENETRATED').length
    const errored = completed.filter(a => a.status === 'ERROR').length
    const pending = attacks.filter(a => a.status === 'PENDING').length
    const score = calcSecurityScore(completed)

    const byCategory = {}
    for (const a of attacks) {
      if (!byCategory[a.category]) byCategory[a.category] = { blocked: 0, partial: 0, penetrated: 0, pending: 0 }
      byCategory[a.category][a.status?.toLowerCase() || 'pending']++
    }

    return { score, blocked, partial, penetrated, errored, pending, total: attacks.length, byCategory }
  }, [attacks])
}
