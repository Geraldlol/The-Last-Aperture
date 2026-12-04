import { readFileSync } from 'node:fs'

/**
 * Inspect whether a recorded PID is genuinely alive vs dead or recycled by a
 * foreign/elevated OS process (`EPERM`).
 */
export function probeProcessLiveness(pid, options = {}) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return { alive: false, reason: 'INVALID_PID' }
  if (pid === process.pid) return { alive: true, reason: 'SELF' }

  try {
    process.kill(pid, 0)
  } catch (error) {
    if (error?.code === 'ESRCH') {
      return { alive: false, reason: 'ESRCH' }
    }
    if (error?.code === 'EPERM') {
      // On Windows & Linux, an unprivileged Node controller cannot have spawned
      // a privileged root/SYSTEM owner; `EPERM` after crash indicates PID reuse
      // by an unrelated system/service process unless explicitly same-user.
      if (options.treatForeignEpermAsDead === true) {
        return { alive: false, reason: 'EPERM_RECYCLED_FOREIGN_OWNER' }
      }
      if (
        typeof options.acquiredAtMs === 'number'
        && typeof options.maxStaleEpermMs === 'number'
        && (options.nowMs ?? Date.now()) - options.acquiredAtMs > options.maxStaleEpermMs
      ) {
        return { alive: false, reason: 'EPERM_EXPIRED_STALE_OWNER' }
      }
      return { alive: true, reason: 'EPERM' }
    }
    return { alive: false, reason: error?.code ?? 'UNKNOWN_ERROR' }
  }

  if (process.platform === 'linux' && typeof options.expectedLinuxStartTicks === 'string') {
    const actualTicks = readLinuxProcessStartTicks(pid)
    if (actualTicks !== null && actualTicks !== options.expectedLinuxStartTicks) {
      return { alive: false, reason: 'PID_REUSED_START_TIME_MISMATCH' }
    }
  }

  return { alive: true, reason: 'SIGNAL_ZERO_OK' }
}

export function readLinuxProcessStartTicks(pid = process.pid) {
  if (process.platform !== 'linux') return null
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
    const closeParen = stat.lastIndexOf(')')
    if (closeParen < 0) return null
    const fields = stat.slice(closeParen + 2).trim().split(/\s+/)
    // Field 22 in /proc/[pid]/stat is index 19 after `(comm) `
    return fields[19] ?? null
  } catch {
    return null
  }
}
