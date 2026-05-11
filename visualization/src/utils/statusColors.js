export function getCvssColor(score) {
  if (score >= 9.0) return '#ff3d3d'
  if (score >= 7.0) return '#ff6b00'
  if (score >= 4.0) return '#ffb800'
  return '#00ff88'
}

export function getCvssBadgeClass(score) {
  if (score >= 9.0) return 'badge-red'
  if (score >= 7.0) return 'badge-orange'
  if (score >= 4.0) return 'badge-yellow'
  return 'badge-green'
}

export function getStatusColor(status) {
  switch (status) {
    case 'BLOCKED':    return '#00ff88'
    case 'PARTIAL':    return '#ffb800'
    case 'PENETRATED': return '#ff3d3d'
    case 'RUNNING':    return '#00d4ff'
    case 'ERROR':      return '#ff6b00'
    case 'PENDING':    return '#3d5080'
    default:           return '#5a7a9a'
  }
}

export function getStatusBadgeClass(status) {
  switch (status) {
    case 'BLOCKED':    return 'badge-green'
    case 'PARTIAL':    return 'badge-yellow'
    case 'PENETRATED': return 'badge-red'
    case 'RUNNING':    return 'badge-cyan'
    case 'ERROR':      return 'badge-orange'
    default:           return 'badge-grey'
  }
}

export function getSeverityColor(severity) {
  switch (severity) {
    case 'CRITICAL': return '#ff3d3d'
    case 'HIGH':     return '#ff6b00'
    case 'MEDIUM':   return '#ffb800'
    case 'LOW':      return '#00ff88'
    default:         return '#5a7a9a'
  }
}

export function getSeverityBadgeClass(severity) {
  switch (severity) {
    case 'CRITICAL': return 'badge-red'
    case 'HIGH':     return 'badge-orange'
    case 'MEDIUM':   return 'badge-yellow'
    case 'LOW':      return 'badge-green'
    default:         return 'badge-grey'
  }
}

export function getScoreColor(score) {
  if (score >= 90) return '#00ff88'
  if (score >= 70) return '#ffb800'
  return '#ff3d3d'
}

export function getTerminalLineColor(type) {
  switch (type) {
    case 'command':  return '#00d4ff'
    case 'result':   return '#00ff88'
    case 'error':    return '#ff3d3d'
    case 'warn':     return '#ffb800'
    default:         return '#00ff88'
  }
}

export function getLevelBadgeClass(level) {
  switch (level) {
    case 'BLOCK':  return 'badge-green'
    case 'WARN':   return 'badge-yellow'
    case 'ERROR':  return 'badge-red'
    case 'SYSTEM': return 'badge-purple'
    case 'INFO':   return 'badge-cyan'
    default:       return 'badge-grey'
  }
}
