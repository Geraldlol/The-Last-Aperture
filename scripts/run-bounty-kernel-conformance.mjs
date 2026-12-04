#!/usr/bin/env node

import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { isMainModule } from './lib/main-module.mjs'

const CONFORMANCE_SCRIPT = fileURLToPath(new URL('../proxy/conformance.py', import.meta.url))
const PYTHON_CANDIDATES = Object.freeze(['python3', 'python', 'py'])

export function resolvePython3Command({ spawnImpl = spawnSync } = {}) {
  for (const executable of PYTHON_CANDIDATES) {
    const probe = spawnImpl(
      executable,
      ['-I', '-B', '-c', 'import sys; sys.stdout.write(str(sys.version_info[0]))'],
      {
        encoding: 'utf8',
        shell: false,
        windowsHide: true,
      },
    )
    if (!probe.error && probe.status === 0 && String(probe.stdout ?? '').trim() === '3') {
      return executable
    }
  }
  return null
}

export function runBountyKernelConformance({
  spawnImpl = spawnSync,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  const pythonCommand = resolvePython3Command({ spawnImpl })
  if (pythonCommand === null) {
    stderr.write(
      `bounty-kernel-conformance: no Python 3 interpreter found (tried: ${PYTHON_CANDIDATES.join(', ')})\n`,
    )
    return 1
  }
  const result = spawnImpl(
    pythonCommand,
    ['-I', '-B', CONFORMANCE_SCRIPT],
    {
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
    },
  )
  if (result.error) {
    stderr.write(`bounty-kernel-conformance: ${result.error.message}\n`)
    return 1
  }
  if (result.stdout) stdout.write(result.stdout)
  if (result.stderr) stderr.write(result.stderr)
  if (result.status !== 0) {
    return result.status ?? 1
  }
  let parsed
  try {
    parsed = JSON.parse(String(result.stdout ?? ''))
  } catch (error) {
    stderr.write(`bounty-kernel-conformance: invalid JSON output: ${error.message}\n`)
    return 1
  }
  if (
    !Array.isArray(parsed?.mismatches)
    || parsed.mismatches.length > 0
    || !Array.isArray(parsed?.user_agent?.mismatches)
    || parsed.user_agent.mismatches.length > 0
  ) {
    stderr.write('bounty-kernel-conformance: Python kernel reported mismatches\n')
    return 1
  }
  return 0
}

if (isMainModule(import.meta.url)) {
  process.exitCode = runBountyKernelConformance()
}
