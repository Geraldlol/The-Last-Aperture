#!/usr/bin/env node

import { createHash } from 'node:crypto'
import { constants as fsConstants } from 'node:fs'
import { lstat, open, realpath } from 'node:fs/promises'
import { isAbsolute, join, parse, relative, resolve } from 'node:path'
import { TextDecoder } from 'node:util'

import { probeProcessLiveness, readLinuxProcessStartTicks } from './lib/core/lock.mjs'
import { assertLocalFilesystemEndpoint } from './lib/filesystem-endpoint.mjs'
import { isMainModule } from './lib/main-module.mjs'
import { terminalSafeJson, terminalSafeText } from './lib/terminal-text.mjs'
import { PLATFORM_VERSION } from './lib/version.mjs'

const MAX_ATTESTATION_BYTES = 8 * 1024
const OPEN_READ_FLAGS = fsConstants.O_RDONLY
  | (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0)
  | (typeof fsConstants.O_NONBLOCK === 'number' ? fsConstants.O_NONBLOCK : 0)
const DEFAULT_OBJECTIVE = 'Run the full authorized assessment and integration workflow for the named target.'

export const ENGAGE_HELP = `The Last Aperture unified engagement ${PLATFORM_VERSION}

Usage:
  last-aperture engage unleash <target> [--json]
  last-aperture engage policy init --origin <https://origin> [--origin <https://origin> ...] [--control-root <dir>] [--noise-profile <AUTO|AGGRESSIVE|BALANCED|CAUTIOUS>] [--environment <LAB|PRE_PRODUCTION|PRODUCTION|UNKNOWN>] [--risk-tolerance <HIGH|MODERATE|LOW|UNSPECIFIED>] [--ttl-hours <hours>] [--json]
  last-aperture engage policy allow <https://origin> [--control-root <dir>] [--json]
  last-aperture engage run <target> --attestation-file <file> --profile <full|repository-read|web|reverse|offline> --out <new-directory> [--target-kind <kind>] [--objective <text>] [--credential-reference <name> ...] [--input <kind=absolute-path> ...] [--json]
  last-aperture engage resume <campaign-or-engagement-directory> [--json]
  last-aperture engage status <campaign-or-engagement-directory> [--json]
  last-aperture engage confirm <campaign-directory> --action-id <id> --assessment-sha256 <sha256> --reason <text> [--json]
  last-aperture engage pause <campaign-directory> [--reason <text>] [--json]
  last-aperture engage rollback <campaign-directory> --reason <text> [--json]
  last-aperture engage stop <campaign-or-engagement-directory> [--reason <text>] [--json]
  last-aperture engage work next <engagement-directory> [--json]
  last-aperture engage work status <engagement-directory> [--json]
  last-aperture engage work submit <engagement-directory> --work-id <repository-work:sha256> --result <absolute-json-path> [--json]
  last-aperture engage work finalize <engagement-directory> [--json]
  last-aperture engage work validate <engagement-directory> [--json]

Authenticated browser sessions:
  --credential-reference browser:<32-character a-p Chrome-extension-id>
  [--input configuration=<absolute-page-session-adapter.json>]

Unleash is the target-only Point-Click-Shoot path. Controller-owned deployment
policy, storage, provider configuration, and credentials remain outside runtime
input. Stop is the durable kill switch. Pause closes new dispatch while in-flight
work settles; Resume requires the exclusive swarm owner. Rollback cancels future
local work and inert proposals and never claims target-side effects were reversed.
Only a dead owner's exact lock is reclaimable.
The legacy run command stores one bounded ordinary-language operator
statement and remains available for explicit engagement intake.
`

const BOOLEAN_OPTIONS = new Set(['help', 'json'])
const REPEATABLE_OPTIONS = new Set(['credential-reference', 'input', 'origin'])
const TARGET_KINDS = new Set(['https', 'repository', 'artifact', 'process', 'device', 'browser'])
const INPUT_KINDS = new Set(['artifact', 'capture', 'configuration', 'plan'])
const AUTHORIZATION_PROFILES = new Set(['full', 'repository-read', 'web', 'reverse', 'offline'])

function cliError(code, message) {
  const error = new Error(message)
  error.name = 'EngageCliError'
  error.code = code
  return error
}

function comparablePath(path) {
  return process.platform === 'win32' ? path.toLowerCase() : path
}

async function inspectAttestationPath(path) {
  const directMeta = await lstat(path, { bigint: true })
  if (directMeta.isSymbolicLink()) {
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file path cannot be a symbolic link')
  }
  const canonical = await realpath(path)
  assertLocalFilesystemEndpoint(canonical, 'engagement attestation file')
  const metadata = await lstat(canonical, { bigint: true })
  if (!metadata.isFile() || metadata.isSymbolicLink()) {
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation path must resolve to a regular file')
  }
  return { canonical, metadata }
}

function parseArguments(argv) {
  if (!Array.isArray(argv) || argv.some((value) => typeof value !== 'string')) {
    throw cliError('ENGAGE_CLI_INVALID', 'engage arguments must be strings')
  }
  const positionals = []
  const options = new Map()
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index]
    if (!token.startsWith('--')) {
      positionals.push(token)
      continue
    }
    const name = token.slice(2)
    if (name.length === 0 || name.includes('=')) {
      throw cliError('ENGAGE_CLI_OPTION_INVALID', `unknown engage option syntax: ${token}`)
    }
    if (BOOLEAN_OPTIONS.has(name)) {
      if (options.has(name)) throw cliError('ENGAGE_CLI_OPTION_DUPLICATE', `duplicate engage option: --${name}`)
      options.set(name, true)
      continue
    }
    const value = argv[index + 1]
    if (value === undefined || value.startsWith('--')) {
      throw cliError('ENGAGE_CLI_OPTION_VALUE_REQUIRED', `engage option requires one value: --${name}`)
    }
    index += 1
    if (REPEATABLE_OPTIONS.has(name)) {
      options.set(name, [...(options.get(name) ?? []), value])
    } else if (options.has(name)) {
      throw cliError('ENGAGE_CLI_OPTION_DUPLICATE', `duplicate engage option: --${name}`)
    } else {
      options.set(name, value)
    }
  }
  return { positionals, options }
}

function assertCommand(parsed) {
  const [topLevel, ...positionals] = parsed.positionals
  let command = topLevel
  let rest = positionals
  if (topLevel === 'work') {
    const [workAction, ...workRest] = positionals
    if (!['next', 'status', 'submit', 'finalize', 'validate'].includes(workAction ?? '')) {
      throw cliError('ENGAGE_CLI_COMMAND_INVALID', `unknown engage work command: ${workAction ?? '(none)'}`)
    }
    command = `work-${workAction}`
    rest = workRest
  }
  if (topLevel === 'policy') {
    const [policyAction, ...policyRest] = positionals
    if (!['init', 'allow'].includes(policyAction ?? '')) {
      throw cliError('ENGAGE_CLI_COMMAND_INVALID', `unknown engage policy command: ${policyAction ?? '(none)'}`)
    }
    command = `policy-${policyAction}`
    rest = policyRest
    if (command === 'policy-init' && rest.length !== 0) {
      throw cliError('ENGAGE_CLI_USAGE', 'engage policy init takes --origin <https://...> options without positionals')
    }
    if (command === 'policy-allow' && rest.length !== 1) {
      throw cliError('ENGAGE_CLI_USAGE', 'engage policy allow requires exactly one <https://origin> argument')
    }
    const allowedPolicy = command === 'policy-init'
      ? new Set(['origin', 'control-root', 'noise-profile', 'environment', 'risk-tolerance', 'ttl-hours', 'json', 'help'])
      : new Set(['control-root', 'json', 'help'])
    for (const name of parsed.options.keys()) {
      if (!allowedPolicy.has(name)) {
        throw cliError('ENGAGE_CLI_OPTION_UNKNOWN', `engage ${command} does not support --${name}`)
      }
    }
    if (command === 'policy-init' && (parsed.options.get('origin') ?? []).length === 0) {
      throw cliError('ENGAGE_CLI_OPTION_REQUIRED', 'engage policy init requires at least one --origin <https://origin>')
    }
    return { command, operand: rest[0] ?? null }
  }
  if (!['unleash', 'run', 'resume', 'status', 'confirm', 'pause', 'rollback', 'stop', 'work-next', 'work-status', 'work-submit', 'work-finalize', 'work-validate'].includes(command ?? '')) {
    throw cliError('ENGAGE_CLI_COMMAND_INVALID', `unknown engage command: ${command ?? '(none)'}`)
  }
  if (rest.length !== 1) {
    throw cliError(
      'ENGAGE_CLI_USAGE',
      command === 'unleash'
        ? 'engage unleash requires exactly one target'
        : `engage ${command} requires exactly one target or engagement directory`,
    )
  }
  const allowed = command === 'unleash'
    ? new Set(['json', 'help'])
    : command === 'run'
    ? new Set(['attestation-file', 'profile', 'out', 'target-kind', 'objective', 'credential-reference', 'input', 'json', 'help'])
    : command === 'stop'
      ? new Set(['reason', 'json', 'help'])
      : command === 'pause'
        ? new Set(['reason', 'json', 'help'])
      : command === 'rollback'
        ? new Set(['reason', 'json', 'help'])
      : command === 'confirm'
        ? new Set(['action-id', 'assessment-sha256', 'reason', 'json', 'help'])
      : command === 'work-submit'
        ? new Set(['work-id', 'result', 'json', 'help'])
      : new Set(['json', 'help'])
  for (const name of parsed.options.keys()) {
    if (!allowed.has(name)) {
      throw cliError('ENGAGE_CLI_OPTION_UNKNOWN', `engage ${command} does not support --${name}`)
    }
  }
  if (command === 'run') {
    for (const required of ['attestation-file', 'profile', 'out']) {
      if (typeof parsed.options.get(required) !== 'string') {
        throw cliError('ENGAGE_CLI_OPTION_REQUIRED', `engage run requires --${required} <value>`)
      }
    }
    if (!AUTHORIZATION_PROFILES.has(parsed.options.get('profile'))) {
      throw cliError('ENGAGE_CLI_PROFILE_INVALID', 'engage run requires a supported explicit authorization profile')
    }
  } else if (command === 'confirm') {
    for (const required of ['action-id', 'assessment-sha256', 'reason']) {
      if (typeof parsed.options.get(required) !== 'string') {
        throw cliError('ENGAGE_CLI_OPTION_REQUIRED', `engage confirm requires --${required} <value>`)
      }
    }
  } else if (command === 'rollback' && typeof parsed.options.get('reason') !== 'string') {
    throw cliError('ENGAGE_CLI_OPTION_REQUIRED', 'engage rollback requires --reason <text>')
  } else if (command === 'work-submit') {
    for (const required of ['work-id', 'result']) {
      if (typeof parsed.options.get(required) !== 'string') {
        throw cliError('ENGAGE_CLI_OPTION_REQUIRED', `engage work submit requires --${required} <value>`)
      }
    }
  }
  return { command, operand: rest[0] }
}

function parseTarget(operand, kind) {
  if (kind === undefined) return operand
  if (!TARGET_KINDS.has(kind)) {
    throw cliError('ENGAGE_CLI_TARGET_KIND_INVALID', `unsupported engagement target kind: ${kind}`)
  }
  return { kind, locator: operand }
}

function parseInputs(values = []) {
  return values.map((value) => {
    const separator = value.indexOf('=')
    const kind = separator === -1 ? '' : value.slice(0, separator)
    const locator = separator === -1 ? '' : value.slice(separator + 1)
    if (!INPUT_KINDS.has(kind) || locator.length === 0) {
      throw cliError(
        'ENGAGE_CLI_INPUT_INVALID',
        'engagement input must use artifact, capture, configuration, or plan followed by =absolute-path',
      )
    }
    return { kind, locator }
  })
}

export async function readBoundedAttestation(path) {
  try {
    assertLocalFilesystemEndpoint(path, 'engagement attestation file')
  } catch {
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file must use an absolute local filesystem path')
  }
  if (typeof path !== 'string' || !isAbsolute(path) || resolve(path) !== path) {
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file must use an absolute local filesystem path')
  }
  const sameIdentity = (left, right) => left.dev === right.dev
    && left.ino === right.ino
    && left.mode === right.mode
    && left.nlink === right.nlink
    && left.size === right.size
    && left.mtimeNs === right.mtimeNs
    && left.ctimeNs === right.ctimeNs
  let inspected
  let handle
  let bytes
  try {
    inspected = await inspectAttestationPath(path)
    const before = inspected.metadata
    if (
      !before.isFile()
      || before.isSymbolicLink()
      || before.size < 1n
      || before.size > BigInt(MAX_ATTESTATION_BYTES)
    ) {
      throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file must be one bounded regular non-link file')
    }
    handle = await open(inspected.canonical, OPEN_READ_FLAGS)
    const opened = await handle.stat({ bigint: true })
    if (!opened.isFile() || !sameIdentity(before, opened)) {
      throw cliError('ENGAGE_ATTESTATION_FILE_CHANGED', 'attestation file identity changed while opening')
    }
    const buffer = Buffer.alloc(MAX_ATTESTATION_BYTES + 1)
    let offset = 0
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset)
      if (bytesRead === 0) break
      offset += bytesRead
    }
    const heldAfter = await handle.stat({ bigint: true })
    const pathAfter = (await inspectAttestationPath(path)).metadata
    if (
      offset < 1
      || offset > MAX_ATTESTATION_BYTES
      || !sameIdentity(opened, heldAfter)
      || !sameIdentity(opened, pathAfter)
      || pathAfter.isSymbolicLink()
    ) {
      throw cliError('ENGAGE_ATTESTATION_FILE_CHANGED', 'attestation file changed while it was read')
    }
    bytes = buffer.subarray(0, offset)
  } catch (error) {
    if (error?.name === 'EngageCliError') throw error
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file could not be read as one stable local file')
  } finally {
    await handle?.close()
  }
  let value
  try {
    value = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw cliError('ENGAGE_ATTESTATION_FILE_INVALID', 'attestation file must contain valid UTF-8')
  }
  return value
}

function defaultResolveRuntimeIdentity({ kind, locator }) {
  if (kind === 'process') {
    const pid = Number(String(locator).replace(/^pid:/u, ''))
    const liveness = probeProcessLiveness(pid)
    if (!liveness.alive) {
      throw new Error(`process target ${locator} is not currently running`)
    }
    const ticks = readLinuxProcessStartTicks(pid) ?? 'live'
    return createHash('sha256').update(`local-process:${process.platform}:${pid}:${ticks}`, 'utf8').digest('hex')
  }
  return createHash('sha256').update(`local-device:${process.platform}:${locator}`, 'utf8').digest('hex')
}

async function defaultOperations() {
  const controller = await import('./lib/engagement-controller.mjs')
  const unleash = await import('./lib/unleash-controller.mjs')
  const policyAdmin = await import('./lib/unleash-policy-admin.mjs')
  const operations = {
    unleashTarget: unleash.unleashTarget,
    provisionUnleashPolicy: policyAdmin.provisionUnleashPolicy,
    allowUnleashPolicyOrigin: policyAdmin.allowUnleashPolicyOrigin,
    confirmUnleashActionRisk: unleash.confirmUnleashActionRisk,
    pauseUnleashCampaign: unleash.pauseUnleashCampaign,
    rollbackUnleashCampaign: unleash.rollbackUnleashCampaign,
    resumeUnleashCampaign: unleash.resumeUnleashCampaign,
    getUnleashCampaignStatus: unleash.getUnleashCampaignStatus,
    stopUnleashCampaign: unleash.stopUnleashCampaign,
    readAttestation: readBoundedAttestation,
    startEngagement: (input, deps = {}) => controller.startEngagement(input, {
      resolveRuntimeIdentity: defaultResolveRuntimeIdentity,
      ...deps,
    }),
    resumeEngagement: (input, deps = {}) => controller.resumeEngagement(input, {
      resolveRuntimeIdentity: defaultResolveRuntimeIdentity,
      ...deps,
    }),
    getEngagementStatus: controller.getEngagementStatus,
    stopEngagement: controller.stopEngagement,
    getRepositoryNextWork: controller.getRepositoryNextWork,
    getRepositoryWorkStatus: controller.getRepositoryWorkStatus,
    submitRepositoryWork: controller.submitRepositoryWork,
    finalizeRepositoryWork: controller.finalizeRepositoryWork,
    validateRepositoryWork: controller.validateRepositoryWork,
  }
  operations.identifyManagementBundle = (input) => identifyEngageManagementBundle(input, {
    getUnleashCampaignStatus: operations.getUnleashCampaignStatus,
    getEngagementStatus: operations.getEngagementStatus,
  })
  return operations
}

export async function identifyEngageManagementBundle(
  input,
  { getUnleashCampaignStatus, getEngagementStatus } = {},
) {
  if (
    input === null
    || typeof input !== 'object'
    || Array.isArray(input)
    || Object.keys(input).length !== 1
    || typeof input.bundle !== 'string'
    || typeof getUnleashCampaignStatus !== 'function'
    || typeof getEngagementStatus !== 'function'
  ) {
    throw cliError('ENGAGE_BUNDLE_IDENTITY_INVALID', 'management requires one bundle and both validating controllers')
  }

  const candidates = []
  let unleashFailure
  try {
    candidates.push({
      kind: 'unleash',
      status: await getUnleashCampaignStatus({ bundle: input.bundle }),
    })
  } catch (error) {
    unleashFailure = error
  }

  try {
    candidates.push({
      kind: 'engagement',
      status: await getEngagementStatus({ bundle: input.bundle }),
    })
  } catch {}

  if (candidates.length === 1) return Object.freeze(candidates[0])
  if (candidates.length > 1) {
    throw cliError('ENGAGE_BUNDLE_IDENTITY_AMBIGUOUS', 'bundle validates as both an Unleash campaign and a legacy engagement')
  }
  if (
    unleashFailure !== null
    && typeof unleashFailure === 'object'
    && (
      typeof unleashFailure.run_directory === 'string'
      || typeof unleashFailure.status === 'string'
    )
  ) throw unleashFailure
  throw cliError('ENGAGE_BUNDLE_IDENTITY_INVALID', 'bundle does not validate as an Unleash campaign or a legacy engagement')
}

function assertManagementIdentity(value) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || !['unleash', 'engagement'].includes(value.kind)
    || value.status === null
    || typeof value.status !== 'object'
    || Array.isArray(value.status)
  ) throw cliError('ENGAGE_BUNDLE_IDENTITY_INVALID', 'bundle identity validator returned an invalid result')
  return value
}

function render(result, asJson, stdout) {
  if (asJson) {
    stdout.write(`${terminalSafeJson(result, 2)}\n`)
    return
  }
  if (typeof result?.campaign_id === 'string') {
    const counts = result.route_counts ?? {}
    const target = typeof result.target === 'string'
      ? result.target
      : result.target?.canonical_locator ?? '(unavailable)'
    const lines = [
      `Campaign: ${result.campaign_id}`,
      `Status: ${result.status}`,
      `Target: ${target}`,
      `Plan SHA-256: ${result.plan_sha256}`,
      `Run directory: ${result.run_directory}`,
      `Completed routes: ${Array.isArray(result.completed_routes) ? result.completed_routes.length : 0}`,
      `Routes: total=${counts.total ?? 0} ready=${counts.ready ?? 0} waiting=${counts.waiting ?? 0} unavailable=${counts.unavailable ?? 0} not_applicable=${counts.not_applicable ?? 0} blocked=${counts.blocked ?? 0}`,
      `Gaps: ${result.gap_count ?? 0}`,
    ]
    if (result.swarm !== undefined) {
      lines.push(`BORG: phase=${result.swarm.phase ?? 'UNKNOWN'} gaps=${result.swarm.gap_count ?? result.swarm.gaps?.count ?? 0}`)
    }
    if (result.detection !== undefined) {
      lines.push(
        `Detection: state=${result.detection.state ?? 'UNKNOWN'} profile=${result.detection.profile ?? 'UNSELECTED'} risk=${result.detection.risk_level ?? 'UNKNOWN'} noise=${result.detection.noise_level ?? 'UNKNOWN'}`,
      )
      if (result.detection.state === 'CONFIRMATION_REQUIRED') {
        lines.push(
          `Confirm: action=${result.detection.action_id} assessment_sha256=${result.detection.assessment_sha256}`,
        )
      }
    }
    if (result.pause !== undefined) {
      lines.push(
        `Pause: state=${result.pause.state ?? 'UNKNOWN'} dispatch_open=${result.pause.dispatch_open ?? false} requests=${result.pause.request_count ?? 0}`,
      )
    }
    if (result.rollback !== undefined) {
      lines.push(
        `Rollback: state=${result.rollback.state ?? 'UNKNOWN'} target_effects_reversed=${result.rollback.target_side_effects_reversed ?? false}`,
      )
    }
    if (result.stop_request?.state === 'DURABLY_RECORDED') {
      lines.push(`Stop request: ${result.stop_request.state} settlement=${result.stop_request.settlement}`)
    }
    if (result.resume_control?.state === 'ACTIVE_SWARM_OWNER') {
      lines.push(`Resume: ${result.resume_control.takeover}`)
    }
    if (result.kind === 'last-aperture/unleash-campaign-snapshot') {
      lines.push(
        `Snapshot SHA-256: ${result.snapshot_sha256}`,
        `Frontier: proposals=${result.progress?.proposal_count ?? 0} candidates=${result.progress?.candidate_count ?? 0} inert_actions=${result.progress?.proposed_action_count ?? 0}`,
        `Findings: verified=${result.progress?.verified_finding_count ?? 0} clearance=${result.progress?.assessment_clearance ?? 'NOT_ESTABLISHED'}`,
        `Current gaps: ${result.progress?.current_gap_count ?? result.gap_count ?? 0}`,
        `Controls: stop=${result.controls?.stop?.state ?? 'UNKNOWN'} resume=${result.controls?.resume?.mode ?? 'UNKNOWN'}`,
      )
    }
    stdout.write(`${lines.map((line) => terminalSafeText(line)).join('\n')}\n`)
    return
  }
  if (result?.status === 'POLICY_PROVISIONED') {
    stdout.write(`${[
      `Status: ${result.status}`,
      `Control root: ${result.control_root}`,
      `Policy ID: ${result.policy_id}`,
      `Policy SHA-256: ${result.policy_sha256}`,
      `Generation: ${result.generation}`,
      `Allowed origins: ${(result.allowed_origins ?? []).join(', ')}`,
      `Valid until: ${result.valid_until}`,
    ].map((line) => terminalSafeText(line)).join('\n')}\n`)
    return
  }
  const lines = [
    `Engagement: ${result.engagement_id}`,
    `Status: ${result.status}`,
    `Bundle: ${result.bundle}`,
  ]
  if (Array.isArray(result.completed_routes)) {
    lines.push(`Completed routes: ${result.completed_routes.length}`)
  }
  if (Array.isArray(result.waiting_routes)) {
    lines.push(`Waiting routes: ${result.waiting_routes.length}`)
  }
  stdout.write(`${lines.map((line) => terminalSafeText(line)).join('\n')}\n`)
}

function renderActionRiskPreflight(detection, asJson, stderr) {
  const warning = {
    kind: 'last-aperture/action-risk-preflight',
    message: 'Controller action-risk preflight completed before target dispatch.',
    detection,
  }
  if (asJson) {
    stderr.write(`${terminalSafeJson(warning, 2)}\n`)
    return
  }
  const impacts = Array.isArray(detection?.likely_impacts)
    ? detection.likely_impacts.map(({ impact, level, score }) => `${impact}=${level}(${score})`).join(' ')
    : 'UNKNOWN'
  const controls = Array.isArray(detection?.control_signals)
    ? detection.control_signals
      .map(({ control, relative_exposure_level: level, relative_exposure_score: score }) => (
        `${control}=${level}(${score})`
      ))
      .join(' ')
    : 'UNKNOWN'
  const lines = [
    'Action-risk preflight (before target dispatch)',
    `Action: ${detection?.action_id ?? 'UNKNOWN'}`,
    `Profile: ${detection?.profile ?? 'UNKNOWN'}`,
    `Risk: ${detection?.risk_level ?? 'UNKNOWN'} (${detection?.risk_score ?? 'UNKNOWN'})`,
    `Noise: ${detection?.noise_level ?? 'UNKNOWN'} (${detection?.noise_score ?? 'UNKNOWN'})`,
    `Likely impact: ${impacts}`,
    `Detection surface: ${controls}`,
    `Uncertainty: methodology=${detection?.methodology ?? 'UNKNOWN'} telemetry_coverage=${detection?.telemetry_coverage ?? 'UNKNOWN'} collection_precondition=${detection?.collection_precondition ?? 'UNKNOWN'}`,
    `Confirmation required: ${detection?.confirmation_required === true}`,
    `Assessment SHA-256: ${detection?.assessment_sha256 ?? 'UNKNOWN'}`,
  ]
  stderr.write(`${lines.map((line) => terminalSafeText(line)).join('\n')}\n`)
}

export async function runEngageCli(argv, dependencies = {}) {
  const stdout = dependencies.stdout ?? process.stdout
  const stderr = dependencies.stderr ?? process.stderr
  let asJson = Array.isArray(argv) && argv.includes('--json')
  try {
    assertLocalFilesystemEndpoint(process.cwd(), 'working directory')
    const parsed = parseArguments(argv)
    asJson = parsed.options.get('json') === true
    if (parsed.options.get('help') === true || parsed.positionals.length === 0) {
      stdout.write(ENGAGE_HELP)
      return 0
    }
    const { command, operand } = assertCommand(parsed)
    const defaults = Object.keys(dependencies).some((key) => [
      'unleashTarget',
      'provisionUnleashPolicy',
      'allowUnleashPolicyOrigin',
      'confirmUnleashActionRisk',
      'pauseUnleashCampaign',
      'rollbackUnleashCampaign',
      'resumeUnleashCampaign',
      'getUnleashCampaignStatus',
      'stopUnleashCampaign',
      'identifyManagementBundle',
      'readAttestation',
      'startEngagement',
      'resumeEngagement',
      'getEngagementStatus',
      'stopEngagement',
      'getRepositoryNextWork',
      'getRepositoryWorkStatus',
      'submitRepositoryWork',
      'finalizeRepositoryWork',
      'validateRepositoryWork',
    ].includes(key)) ? {} : await defaultOperations()
    const operations = { ...defaults, ...dependencies }
    const actionRiskPreflight = (detection) => renderActionRiskPreflight(
      detection,
      asJson,
      stderr,
    )
    let result
    if (command === 'policy-init') {
      const ttlRaw = parsed.options.get('ttl-hours')
      result = await operations.provisionUnleashPolicy({
        origins: parsed.options.get('origin') ?? [],
        ...(parsed.options.has('control-root') ? { controlRoot: parsed.options.get('control-root') } : {}),
        ...(parsed.options.has('noise-profile') ? { noiseProfile: parsed.options.get('noise-profile') } : {}),
        ...(parsed.options.has('environment') ? { targetEnvironment: parsed.options.get('environment') } : {}),
        ...(parsed.options.has('risk-tolerance') ? { riskTolerance: parsed.options.get('risk-tolerance') } : {}),
        ...(ttlRaw !== undefined ? { ttlHours: Number(ttlRaw) } : {}),
      })
    } else if (command === 'policy-allow') {
      result = await operations.allowUnleashPolicyOrigin({
        origin: operand,
        ...(parsed.options.has('control-root') ? { controlRoot: parsed.options.get('control-root') } : {}),
      })
    } else if (command === 'unleash') {
      result = await operations.unleashTarget(
        { target: operand },
        { onActionRiskPreflight: actionRiskPreflight },
      )
    } else if (command === 'run') {
      const target = parseTarget(operand, parsed.options.get('target-kind'))
      const inputs = parseInputs(parsed.options.get('input') ?? [])
      const statement = await operations.readAttestation(parsed.options.get('attestation-file'))
      result = await operations.startEngagement({
        target,
        statement,
        authorizationProfile: parsed.options.get('profile'),
        out: parsed.options.get('out'),
        objective: parsed.options.get('objective') ?? DEFAULT_OBJECTIVE,
        credentialReferences: parsed.options.get('credential-reference') ?? [],
        inputs,
      })
    } else if (command === 'confirm') {
      if (typeof operations.confirmUnleashActionRisk !== 'function') {
        throw cliError('ENGAGE_CLI_OPERATION_UNAVAILABLE', 'action-risk confirmation controller is unavailable')
      }
      result = await operations.confirmUnleashActionRisk({
        bundle: operand,
        actionId: parsed.options.get('action-id'),
        assessmentSha256: parsed.options.get('assessment-sha256'),
        reason: parsed.options.get('reason'),
      }, { onActionRiskPreflight: actionRiskPreflight })
    } else if (command === 'pause') {
      if (typeof operations.pauseUnleashCampaign !== 'function') {
        throw cliError('ENGAGE_CLI_OPERATION_UNAVAILABLE', 'Pause controller is unavailable')
      }
      result = await operations.pauseUnleashCampaign({
        bundle: operand,
        reason: parsed.options.get('reason') ?? 'operator requested pause',
      })
    } else if (command === 'rollback') {
      if (typeof operations.rollbackUnleashCampaign !== 'function') {
        throw cliError('ENGAGE_CLI_OPERATION_UNAVAILABLE', 'rollback controller is unavailable')
      }
      result = await operations.rollbackUnleashCampaign({
        bundle: operand,
        reason: parsed.options.get('reason'),
      })
    } else if (command === 'resume') {
      const identity = assertManagementIdentity(await operations.identifyManagementBundle({ bundle: operand }))
      const operation = identity.kind === 'unleash'
        ? operations.resumeUnleashCampaign
        : operations.resumeEngagement
      if (typeof operation !== 'function') throw cliError('ENGAGE_CLI_OPERATION_UNAVAILABLE', 'resume controller is unavailable')
      result = identity.kind === 'unleash'
        ? await operation({ bundle: operand }, { onActionRiskPreflight: actionRiskPreflight })
        : await operation({ bundle: operand })
    } else if (command === 'status') {
      const identity = assertManagementIdentity(await operations.identifyManagementBundle({ bundle: operand }))
      result = identity.status
    } else if (command === 'stop') {
      const identity = assertManagementIdentity(await operations.identifyManagementBundle({ bundle: operand }))
      const operation = identity.kind === 'unleash'
        ? operations.stopUnleashCampaign
        : operations.stopEngagement
      if (typeof operation !== 'function') throw cliError('ENGAGE_CLI_OPERATION_UNAVAILABLE', 'stop controller is unavailable')
      result = await operation({
        bundle: operand,
        reason: parsed.options.get('reason') ?? 'operator requested stop',
      })
    } else if (command === 'work-next') {
      result = await operations.getRepositoryNextWork({ bundle: operand })
    } else if (command === 'work-status') {
      result = await operations.getRepositoryWorkStatus({ bundle: operand })
    } else if (command === 'work-submit') {
      result = await operations.submitRepositoryWork({
        bundle: operand,
        workId: parsed.options.get('work-id'),
        resultPath: parsed.options.get('result'),
      })
    } else if (command === 'work-finalize') {
      result = await operations.finalizeRepositoryWork({ bundle: operand })
    } else {
      result = await operations.validateRepositoryWork({ bundle: operand })
    }
    render(result, asJson, stdout)
    return 0
  } catch (error) {
    const code = typeof error?.code === 'string' ? error.code : 'ENGAGE_CLI_FAILED'
    const message = terminalSafeText(error?.message ?? 'engage command failed')
    const status = typeof error?.status === 'string' ? terminalSafeText(error.status) : 'FAILED'
    const runDirectory = typeof error?.run_directory === 'string'
      ? terminalSafeText(error.run_directory)
      : undefined
    if (asJson) {
      const failure = { status, error: { code, message } }
      if (runDirectory !== undefined) failure.run_directory = runDirectory
      stderr.write(`${terminalSafeJson(failure, 2)}\n`)
    } else {
      const lines = [`last-aperture engage [${code}]: ${message}`]
      if (typeof error?.status === 'string') lines.push(`Status: ${status}`)
      if (runDirectory !== undefined) lines.push(`Run directory: ${runDirectory}`)
      stderr.write(`${lines.map((line) => terminalSafeText(line)).join('\n')}\n`)
    }
    return 1
  }
}

if (isMainModule(import.meta.url)) {
  process.exitCode = await runEngageCli(process.argv.slice(2))
}
