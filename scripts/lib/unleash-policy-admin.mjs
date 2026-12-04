import { spawnSync } from 'node:child_process'
import { chmod, mkdir, readFile } from 'node:fs/promises'
import { join, resolve, win32 } from 'node:path'

import { writeAtomicFile } from './core/fs-safe.mjs'
import { digestUnleashValue } from './unleash-contracts.mjs'
import { defaultUnleashControllerRoot, loadUnleashControllerPolicy } from './unleash-policy-loader.mjs'

function secureControlDirectory(controlRoot) {
  if (process.platform !== 'win32') return
  const systemRoot = process.env.SystemRoot
  if (typeof systemRoot !== 'string' || !win32.isAbsolute(systemRoot)) return
  const whoami = win32.join(systemRoot, 'System32', 'whoami.exe')
  const icacls = win32.join(systemRoot, 'System32', 'icacls.exe')
  const who = spawnSync(whoami, ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
  const sid = who.stdout?.match(/,"(S-[0-9-]+)"\s*$/u)?.[1]
  if (!sid) return
  spawnSync(icacls, [controlRoot, '/grant:r', `*${sid}:(OI)(CI)F`], { windowsHide: true })
  spawnSync(icacls, [controlRoot, '/inheritance:r'], { windowsHide: true })
  spawnSync(icacls, [controlRoot, '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'], { windowsHide: true })
}

function canonicalOrigin(rawOrigin) {
  let parsed
  try {
    parsed = new URL(rawOrigin)
  } catch {
    const error = new Error(`invalid policy origin URL: ${rawOrigin}`)
    error.code = 'UNLEASH_POLICY_ORIGIN_INVALID'
    throw error
  }
  if (
    parsed.protocol !== 'https:'
    || parsed.username !== ''
    || parsed.password !== ''
    || parsed.pathname !== '/'
    || parsed.search !== ''
    || parsed.hash !== ''
  ) {
    // Normalize any https URL down to its exact origin if path was supplied, or reject non-https
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
      const error = new Error('unleash policy origin must be a credential-free https:// origin')
      error.code = 'UNLEASH_POLICY_ORIGIN_INVALID'
      throw error
    }
  }
  return parsed.origin
}

function monotonicTimestamp(previousIso) {
  const nowMs = Date.now()
  const prevMs = previousIso ? Date.parse(previousIso) : 0
  const nextMs = Number.isFinite(prevMs) && prevMs >= nowMs ? prevMs + 1 : nowMs
  return new Date(nextMs).toISOString()
}

async function readOptionalJson(path) {
  try {
    return JSON.parse(await readFile(path, 'utf8'))
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

export async function provisionUnleashPolicy({
  origins = [],
  controlRoot = defaultUnleashControllerRoot(),
  policyId = 'policy:default-https-unleash',
  checkId = 'revocation:default-https-unleash',
  noiseProfile = 'AUTO',
  targetEnvironment = 'LAB',
  riskTolerance = 'HIGH',
  confirmationMode = 'REQUIRED',
  ttlHours = 24 * 30,
  maxActions = 64,
  maxParallelActions = 4,
  maxDurationMs = 3_600_000,
  maxResponseBytes = 4_194_304,
} = {}) {
  const resolvedRoot = resolve(controlRoot)
  const canonicalOrigins = [...new Set(origins.map(canonicalOrigin))].sort()
  if (canonicalOrigins.length === 0) {
    const error = new Error('provisionUnleashPolicy requires at least one https:// origin')
    error.code = 'UNLEASH_POLICY_ORIGIN_REQUIRED'
    throw error
  }

  await mkdir(resolvedRoot, { recursive: true, mode: 0o700 })
  if (process.platform === 'win32') secureControlDirectory(resolvedRoot)
  else await chmod(resolvedRoot, 0o700)

  const policyPath = join(resolvedRoot, 'deployment-policy.json')
  const revocationsPath = join(resolvedRoot, 'revocations.json')
  const highWaterPath = join(resolvedRoot, '.revocation-high-water.json')

  const existingRevocations = await readOptionalJson(revocationsPath)
  const existingHighWater = await readOptionalJson(highWaterPath)
  const previousEntry = existingHighWater?.entries?.find((e) => e.check_id === checkId)
  const prevGeneration = Math.max(
    existingRevocations?.generation ?? 0,
    previousEntry?.high_generation ?? 0,
  )
  const prevUpdated = previousEntry?.high_updated_at ?? existingRevocations?.updated_at ?? null

  const validFromMs = Date.now() - 60_000
  const validUntilMs = validFromMs + Math.max(1, Number(ttlHours)) * 3_600_000

  const policy = {
    schema_version: '1.0.0',
    kind: 'last-aperture/unleash-deployment-policy',
    policy_id: policyId,
    valid_from: new Date(validFromMs).toISOString(),
    valid_until: new Date(validUntilMs).toISOString(),
    allowed_origins: canonicalOrigins,
    allowed_target_families: ['https'],
    allowed_effects: ['OBSERVE'],
    budgets: {
      max_actions: maxActions,
      max_parallel_actions: maxParallelActions,
      max_duration_ms: maxDurationMs,
      max_response_bytes: maxResponseBytes,
    },
    credential_references: [],
    detection: {
      noise_profile: noiseProfile,
      target_environment: targetEnvironment,
      risk_tolerance: riskTolerance,
      confirmation_mode: confirmationMode,
    },
    revocation: {
      check_id: checkId,
      fail_mode: 'CLOSED',
    },
  }

  const policySha256 = digestUnleashValue(policy)
  const generation = prevGeneration + 1
  const updatedAt = monotonicTimestamp(prevUpdated)

  const revocations = {
    schema_version: '1.0.0',
    kind: 'last-aperture/unleash-revocations',
    check_id: checkId,
    policy_sha256: policySha256,
    generation,
    updated_at: updatedAt,
    revoked_policy_ids: existingRevocations?.revoked_policy_ids?.filter((id) => id !== policyId) ?? [],
  }

  await writeAtomicFile(policyPath, `${JSON.stringify(policy, null, 2)}\n`, { mode: 0o600 })
  await writeAtomicFile(revocationsPath, `${JSON.stringify(revocations, null, 2)}\n`, { mode: 0o600 })
  if (process.platform !== 'win32') {
    await chmod(policyPath, 0o600)
    await chmod(revocationsPath, 0o600)
  }

  const verified = await loadUnleashControllerPolicy({ controlRoot: resolvedRoot })
  return {
    status: 'POLICY_PROVISIONED',
    control_root: verified.control_root,
    policy_id: policy.policy_id,
    policy_sha256: verified.policy_sha256,
    allowed_origins: policy.allowed_origins,
    generation,
    valid_until: policy.valid_until,
  }
}

export async function allowUnleashPolicyOrigin({
  origin,
  controlRoot = defaultUnleashControllerRoot(),
  ...options
} = {}) {
  const resolvedRoot = resolve(controlRoot)
  const policyPath = join(resolvedRoot, 'deployment-policy.json')
  const existing = await readOptionalJson(policyPath)
  const mergedOrigins = [
    ...(Array.isArray(existing?.allowed_origins) ? existing.allowed_origins : []),
    canonicalOrigin(origin),
  ]
  return provisionUnleashPolicy({
    controlRoot: resolvedRoot,
    origins: mergedOrigins,
    policyId: existing?.policy_id ?? options.policyId,
    checkId: existing?.revocation?.check_id ?? options.checkId,
    noiseProfile: existing?.detection?.noise_profile ?? options.noiseProfile,
    targetEnvironment: existing?.detection?.target_environment ?? options.targetEnvironment,
    riskTolerance: existing?.detection?.risk_tolerance ?? options.riskTolerance,
    confirmationMode: existing?.detection?.confirmation_mode ?? options.confirmationMode,
    ...options,
  })
}
