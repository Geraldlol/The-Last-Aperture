import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  assertValidFinding,
  validateFinding,
  validateFindingTransition,
} from '../scripts/lib/contracts.mjs'
import {
  displayTriageDisposition,
  displayVerificationStatus,
  hasAuthenticatedTriage,
  hasAuthenticatedVerification,
  isSurvivingFinding,
  TRUSTED_TRIAGE_AUTHORITIES,
  TRUSTED_VERIFICATION_AUTHORITIES,
} from '../scripts/lib/findings.mjs'
import { compareRuns } from '../scripts/lib/lifecycle.mjs'
import {
  buildProofDockerCreateArgs,
  CONTROLLER_DOCKER_RUNTIME,
  FIXED_PROGRAMS,
  isValidDockerRuntimePath,
  LOOPBACK_PROBE_SOURCE,
  normalizeProofWorkerConfig,
} from '../scripts/lib/proof-docker-runner.mjs'
import {
  assertValidProofConfig,
  SUPPORTED_SERVICE_PROOF_PROGRAMS,
} from '../scripts/lib/proof-execution.mjs'
import { renderMarkdownReport, renderSarif, severityOf } from '../scripts/lib/report.mjs'
import {
  isPublicEntrypointReachability,
  PUBLIC_ENTRYPOINT_REACHABILITY,
} from '../scripts/lib/run-engine.mjs'
import { buildVerdictAssessment } from '../scripts/lib/verdict-assessment.mjs'

const SHA = 'a'.repeat(64)

function stageOneFinding(overrides = {}) {
  return {
    candidate_id: 'authz-object-level:orders-read',
    lens: 'web-and-api',
    topic: 'authz-object-level',
    title: 'Cross-tenant order read in public SDK',
    claimed_impact_severity: 'Critical',
    location: ['src/orders.js:42'],
    evidence: 'export async function getOrder(orderId) { return db.orders.findById(orderId) }',
    attack: 'Caller supplies another tenant order ID to the exported SDK entrypoint.',
    impact: 'Cross-tenant order disclosure.',
    reachable_from: 'unknown',
    confidence: 'High',
    proof_plan: 'Invoke getOrder across two seeded tenants and compare against owner control.',
    ...overrides,
  }
}

function minimalRun(findings, overrides = {}) {
  return {
    schema_version: '7.0.0',
    run_id: 'run:2026-09-12T00-00-00-000Z:0123456789ab',
    state: 'COMPLETED',
    phase: 'FINALIZED',
    created_at: '2026-09-12T00:00:00.000Z',
    capability_mode: 'LOCAL_DYNAMIC',
    plan_digest: SHA,
    policy_digest: SHA,
    lens_pack_digest: SHA,
    repository: {
      root: '/repo',
      tree_digest: SHA,
      dirty: false,
    },
    scope: {
      included_paths: ['src/orders.js'],
      excluded_paths: [],
    },
    activated_lenses: ['web-and-api'],
    jobs: [{
      job_id: 'lens:web-and-api',
      kind: 'LENS',
      lens: 'web-and-api',
      state: 'SUCCEEDED',
      coverage_authority: 'CONTROLLER_OBSERVED_CONSUMPTION',
      producer: { name: 'fixture', version: '1.0.0', instance_id: 'inst-1' },
      input_sha256: SHA,
      attempt_id: 'attempt-1',
      receipt_sha256: SHA,
    }],
    coverage: {
      inventory: ['src/orders.js'],
      examined: ['src/orders.js'],
      unexamined: [],
      lenses: [{
        lens: 'web-and-api',
        status: 'RAN',
        applicable_paths: ['src/orders.js'],
        examined_paths: ['src/orders.js'],
        reason: 'completed',
      }],
      gaps: [],
    },
    findings,
    errors: [],
    ...overrides,
  }
}

test('operator-attested and controller-authenticated authorities are trusted while provider/legacy stay untrusted', () => {
  assert.deepEqual(
    [...TRUSTED_TRIAGE_AUTHORITIES].sort(),
    ['CONTROLLER_AUTHENTICATED_TRIAGE', 'OPERATOR_ATTESTED_TRIAGE'],
  )
  assert.deepEqual(
    [...TRUSTED_VERIFICATION_AUTHORITIES].sort(),
    ['CONTROLLER_AUTHENTICATED_ORACLE', 'OPERATOR_ATTESTED_PROOF'],
  )

  const unauthenticatedDrop = stageOneFinding({
    effective_severity: 'Medium',
    triage_disposition: 'dropped',
    triage_authority: 'UNAUTHENTICATED_PROVIDER_ASSERTION',
    drop_reason: 'Duplicate of another candidate.',
  })
  assert.equal(hasAuthenticatedTriage(unauthenticatedDrop), false)
  assert.equal(displayTriageDisposition(unauthenticatedDrop), 'CLAIMED_DROPPED')
  assert.equal(isSurvivingFinding(unauthenticatedDrop), true)

  const legacyDisproved = stageOneFinding({
    effective_severity: 'Medium',
    triage_disposition: 'queued',
    existence_check: { status: 'located', method: 'ast', observed: 'tenant guard enforced' },
    proof_tier: 'T1',
    verification_status: 'DISPROVED',
    disproof_basis: 'falsified-code-premise',
    reason: 'Guard verified.',
  })
  assert.equal(hasAuthenticatedVerification(legacyDisproved), false)
  assert.equal(displayVerificationStatus(legacyDisproved), 'CLAIMED_DISPROVED')
  assert.equal(isSurvivingFinding(legacyDisproved), true)

  const attestedDrop = {
    ...unauthenticatedDrop,
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
  }
  assert.equal(hasAuthenticatedTriage(attestedDrop), true)
  assert.equal(displayTriageDisposition(attestedDrop), 'dropped')
  assert.equal(isSurvivingFinding(attestedDrop), false)

  const attestedDisproved = {
    ...legacyDisproved,
    verification_authority: 'OPERATOR_ATTESTED_PROOF',
  }
  assert.equal(hasAuthenticatedVerification(attestedDisproved), true)
  assert.equal(displayVerificationStatus(attestedDisproved), 'DISPROVED')
  assert.equal(isSurvivingFinding(attestedDisproved), false)
})

test('operator-attested triage and proof transitions can update reachability, lower severity, and confirm public-api findings', () => {
  assert.deepEqual(PUBLIC_ENTRYPOINT_REACHABILITY, ['exported-entrypoint', 'public-api'])
  assert.equal(isPublicEntrypointReachability('public-api'), true)
  assert.equal(isPublicEntrypointReachability('exported-entrypoint'), true)

  const stage1 = stageOneFinding({
    reachable_from: 'contingent:sdk-consumer',
    contingent_fact: 'Consumer exposes SDK method.',
    contingent_query: 'grep getOrder',
  })
  assertValidFinding(stage1, { stage: 1 })

  const providerTriaged = {
    ...stage1,
    effective_severity: 'Medium',
    triage_disposition: 'queued',
    triage_authority: 'UNAUTHENTICATED_PROVIDER_ASSERTION',
  }
  assert.equal(validateFindingTransition(stage1, providerTriaged).valid, true)

  // Unauthenticated provider cannot rewrite reachability or triage disposition after Stage 2.
  const illegalProviderRewrite = {
    ...providerTriaged,
    reachable_from: 'public-api',
  }
  delete illegalProviderRewrite.contingent_fact
  delete illegalProviderRewrite.contingent_query
  assert.equal(validateFindingTransition(providerTriaged, illegalProviderRewrite).valid, false)

  // Operator-attested triage CAN resolve reachability to public-api and adjust severity.
  const operatorTriaged = {
    ...providerTriaged,
    reachable_from: 'public-api',
    effective_severity: 'Low',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
  }
  delete operatorTriaged.contingent_fact
  delete operatorTriaged.contingent_query
  const triageCheck = validateFindingTransition(providerTriaged, operatorTriaged)
  assert.equal(triageCheck.valid, true, JSON.stringify(triageCheck.errors))

  // Operator-attested proof CAN transition Stage 2 -> Stage 3 CONFIRMED at Critical/High without Medium cap on public-api.
  const operatorConfirmed = {
    ...operatorTriaged,
    effective_severity: 'Critical',
    existence_check: { status: 'located', method: 'snapshot-ast' },
    proof_tier: 'T1',
    verification_status: 'CONFIRMED',
    verification_authority: 'OPERATOR_ATTESTED_PROOF',
    artifact: { path: 'proofs/orders.test.mjs', sha256: SHA },
    command: 'node --test proofs/orders.test.mjs',
    pre_result: {
      assertion: 'Tenant B read Tenant A order',
      path_reached: 'src/orders.js:42',
      control: 'Tenant A owner read succeeded',
      control_status: 'passed',
    },
  }
  const proofCheck = validateFindingTransition(operatorTriaged, operatorConfirmed)
  assert.equal(proofCheck.valid, true, JSON.stringify(proofCheck.errors))
  assert.equal(validateFinding(operatorConfirmed, { stage: 3 }).valid, true)

  // Operator-attested proof CAN also upgrade a Stage 3 UNPROVEN finding to CONFIRMED and drop blocking_reason.
  const unprovenStage3 = {
    ...operatorTriaged,
    effective_severity: 'Medium',
    existence_check: { status: 'located', method: 'snapshot-ast' },
    proof_tier: 'T3',
    verification_status: 'UNPROVEN',
    verification_authority: 'UNAUTHENTICATED_PROVIDER_ASSERTION',
    blocking_reason: 'Dynamic runtime initially unavailable.',
  }
  const upgradedStage3 = validateFindingTransition(unprovenStage3, operatorConfirmed)
  assert.equal(upgradedStage3.valid, true, JSON.stringify(upgradedStage3.errors))
})

test('report, SARIF, verdict assessment, and lifecycle honor authenticated triage and proof authorities', () => {
  const confirmed = stageOneFinding({
    candidate_id: 'cand:confirmed',
    reachable_from: 'exported-entrypoint',
    claimed_impact_severity: 'High',
    effective_severity: 'High',
    triage_disposition: 'queued',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
    existence_check: { status: 'located', method: 'ast' },
    proof_tier: 'T1',
    verification_status: 'CONFIRMED',
    verification_authority: 'OPERATOR_ATTESTED_PROOF',
    artifact: { path: 'proofs/repro.mjs', sha256: SHA },
    command: 'node proofs/repro.mjs',
    pre_result: {
      assertion: 'reproduced',
      path_reached: 'src/orders.js:42',
      control: 'passed',
      control_status: 'passed',
    },
  })
  const lowered = stageOneFinding({
    candidate_id: 'cand:lowered',
    title: 'Low priority authenticated triage finding',
    reachable_from: 'public-api',
    claimed_impact_severity: 'Medium',
    effective_severity: 'Low',
    triage_disposition: 'queued',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
    existence_check: { status: 'located', method: 'ast' },
    proof_tier: 'T1',
    verification_status: 'CONFIRMED',
    verification_authority: 'OPERATOR_ATTESTED_PROOF',
    artifact: { path: 'proofs/low.mjs', sha256: SHA },
    command: 'node proofs/low.mjs',
    pre_result: {
      assertion: 'reproduced',
      path_reached: 'src/orders.js:42',
      control: 'passed',
      control_status: 'passed',
    },
  })
  const cappedUnproven = stageOneFinding({
    candidate_id: 'cand:capped',
    title: 'Unproven claim with authenticated triage',
    reachable_from: 'unknown',
    claimed_impact_severity: 'Critical',
    effective_severity: 'High',
    triage_disposition: 'queued',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
    existence_check: { status: 'located', method: 'ast' },
    proof_tier: 'T0',
    verification_status: 'UNPROVEN',
    blocking_reason: 'No dynamic harness.',
  })
  const dropped = stageOneFinding({
    candidate_id: 'cand:dropped',
    title: 'Withdrawn duplicate finding',
    claimed_impact_severity: 'High',
    effective_severity: 'Medium',
    triage_disposition: 'dropped',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
    drop_reason: 'Superseded by cand:confirmed after operator review.',
  })
  const disproved = stageOneFinding({
    candidate_id: 'cand:disproved',
    location: ['src/orders.js:99'],
    title: 'Disproved by operator oracle',
    claimed_impact_severity: 'Critical',
    effective_severity: 'Low',
    triage_disposition: 'queued',
    triage_authority: 'OPERATOR_ATTESTED_TRIAGE',
    existence_check: { status: 'located', method: 'ast', observed: 'Strict tenant check on line 99' },
    proof_tier: 'T1',
    verification_status: 'DISPROVED',
    verification_authority: 'OPERATOR_ATTESTED_PROOF',
    disproof_basis: 'falsified-code-premise',
    reason: 'Handler enforces tenant ownership before query.',
  })

  assert.equal(severityOf(confirmed), 'High')
  assert.equal(severityOf(lowered), 'Low')
  assert.equal(severityOf(cappedUnproven), 'Medium')

  const currentRun = minimalRun([confirmed, lowered, cappedUnproven, dropped, disproved])
  const markdown = renderMarkdownReport(currentRun)
  assert.match(markdown, /^### High \(confirmed\) — Cross-tenant order read in public SDK/m)
  assert.match(markdown, /## Withdrawn candidates/)
  assert.match(markdown, /cand:dropped/)
  assert.match(markdown, /cand:disproved/)
  assert.match(markdown, /DROPPED before proof/)
  assert.match(markdown, /DISPROVED \\\(falsified-code-premise\\\)/)

  const sarif = renderSarif(currentRun)
  const results = sarif.runs[0].results
  const byId = new Map(results.map((entry) => [entry.properties.candidate_id, entry]))
  assert.equal(byId.get('cand:confirmed').rank, 80)
  assert.equal(byId.get('cand:lowered').rank, 20)
  assert.equal(byId.get('cand:capped').rank, 50)
  assert.equal(byId.get('cand:dropped').suppressions?.length, 1)
  assert.equal(byId.get('cand:disproved').suppressions?.length, 1)
  assert.equal(sarif.runs[0].invocations[0].properties.withdrawn_candidates, 2)
  assert.equal(sarif.runs[0].invocations[0].properties.unverified_high_impact_claims, 1)

  const verdict = buildVerdictAssessment(currentRun, { candidateId: 'cand:confirmed' })
  assert.equal(verdict.semantic_verifier, 'OPERATOR_ATTESTED_PROOF')
  assert.deepEqual(verdict.findings[0].unmet_requirements, ['SOURCE_ANCHOR_NOT_RECORDED'])

  // Lifecycle comparison yields 'fixed' when withdrawn by authenticated proof/triage, and 'claimed-fixed' for bare absence.
  const baselineOpen = stageOneFinding({
    candidate_id: 'cand:disproved',
    location: ['src/orders.js:99'],
    title: 'Disproved by operator oracle',
    claimed_impact_severity: 'Critical',
    effective_severity: 'Medium',
    triage_disposition: 'queued',
    existence_check: { status: 'located', method: 'ast' },
    proof_tier: 'T0',
    verification_status: 'UNPROVEN',
    blocking_reason: 'Pending dynamic check.',
  })
  const baselineRun = minimalRun([baselineOpen], {
    run_id: 'run:2026-09-11T00-00-00-000Z:0123456789ab',
  })
  const fixedComparison = compareRuns(baselineRun, minimalRun([disproved]))
  assert.equal(fixedComparison.counts.fixed, 1)
  assert.equal(fixedComparison.counts['claimed-fixed'], 0)
  assert.equal(fixedComparison.results[0].semantic_resolution_authority, 'OPERATOR_ATTESTED_PROOF')

  const absentComparison = compareRuns(baselineRun, minimalRun([]))
  assert.equal(absentComparison.counts.fixed, 0)
  assert.equal(absentComparison.counts['claimed-fixed'], 1)
})

test('LOOPBACK_PROBE_SOURCE accepts IPv4, IPv6, wildcard, and dual-stack listeners while rejecting non-loopback bindings', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'rta-loopback-probe-'))
  t.after(() => rm(dir, { recursive: true, force: true }))

  const server = createServer((socket) => socket.end())
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise((resolve) => server.close(resolve)))
  const { port } = server.address()
  const portHex = port.toString(16).toUpperCase().padStart(4, '0')

  const preloadPath = join(dir, 'preload.cjs')
  await writeFile(preloadPath, [
    'const fs = require("node:fs");',
    'const net = require("node:net");',
    'const origRead = fs.readFileSync;',
    'const origConnect = net.createConnection;',
    'fs.readFileSync = function(path, enc) {',
    '  if (path === "/proc/net/tcp") return process.env.MOCK_TCP;',
    '  if (path === "/proc/net/tcp6") {',
    '    if (process.env.MOCK_TCP6_MISSING === "1") {',
    '      const err = new Error("ENOENT"); err.code = "ENOENT"; throw err;',
    '    }',
    '    return process.env.MOCK_TCP6;',
    '  }',
    '  return origRead.call(this, path, enc);',
    '};',
    'const { EventEmitter } = require("node:events");',
    'net.createConnection = function(opts) {',
    '  const sock = new EventEmitter();',
    '  sock.destroy = () => {};',
    '  if (process.env.MOCK_V6_ONLY === "1" && opts.host === "127.0.0.1") {',
    '    process.nextTick(() => sock.emit("error", Object.assign(new Error("ECONNREFUSED"), { code: "ECONNREFUSED" })));',
    '    return sock;',
    '  }',
    '  process.nextTick(() => sock.emit("connect"));',
    '  return sock;',
    '};',
  ].join('\n'), 'utf8')

  const runProbe = (env) => spawnSync(
    process.execPath,
    ['--require', preloadPath, '-e', LOOPBACK_PROBE_SOURCE, '127.0.0.1', String(port), '1000'],
    { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 5_000 },
  )

  const header = '  sl  local_address rem_address   st\n'
  const tcpLine = (addr) => `${header}   0: ${addr}:${portHex} 00000000:0000 0A\n`

  // 1. Standard Express/Fastify app.listen(port) -> IPv6 :: wildcard
  assert.equal(runProbe({
    MOCK_TCP: header,
    MOCK_TCP6: tcpLine('00000000000000000000000000000000'),
  }).status, 0)

  // 2. IPv4 0.0.0.0 wildcard inside --network=none container
  assert.equal(runProbe({
    MOCK_TCP: tcpLine('00000000'),
    MOCK_TCP6_MISSING: '1',
  }).status, 0)

  // 3. IPv6 ::1 only (127.0.0.1 refuses, ::1 fallback succeeds)
  assert.equal(runProbe({
    MOCK_TCP: header,
    MOCK_TCP6: tcpLine('00000000000000000000000001000000'),
    MOCK_V6_ONLY: '1',
  }).status, 0)

  // 4. Dual-stack IPv4 127.0.0.1 + IPv6 ::1 on the same port
  assert.equal(runProbe({
    MOCK_TCP: tcpLine('0100007F'),
    MOCK_TCP6: tcpLine('00000000000000000000000001000000'),
  }).status, 0)

  // 5. Pre-boot no listener -> exit code 1
  assert.equal(runProbe({
    MOCK_TCP: header,
    MOCK_TCP6: header,
  }).status, 1)

  // 6. Non-loopback/non-wildcard specific interface (10.0.0.1 -> 0100000A) -> exit code 3
  assert.equal(runProbe({
    MOCK_TCP: tcpLine('0100000A'),
    MOCK_TCP6: header,
  }).status, 3)
})

test('proof runner and schema support broadened programs and custom absolute Docker runtime paths', () => {
  const expectedPrograms = ['node', 'npm', 'npx', 'python3', 'pytest', 'go', 'java', 'cargo', 'dotnet']
  assert.deepEqual(Object.keys(FIXED_PROGRAMS), expectedPrograms)
  assert.deepEqual([...SUPPORTED_SERVICE_PROOF_PROGRAMS], expectedPrograms)

  for (const program of expectedPrograms) {
    const config = {
      schema_version: '3.0.0',
      job_id: 'proof-verification:cand-1',
      proof_files: [{ path: 'proof/repro.txt', contents: 'ok' }],
      command: { program, args: ['--version'] },
      control_command: { program, args: ['--help'] },
      service: {
        protocol: 'loopback-tcp-v1',
        command: { program, args: ['serve'] },
        port: 8080,
        startup_timeout_ms: 5000,
        probe_interval_ms: 100,
      },
      strategy: { id: 'loopback.repro', version: '1.0.0' },
      oracle: { id: 'exit.oracle', attack_exit_codes: [0], control_exit_codes: [1] },
      limits: { timeout_ms: 5000, kill_grace_ms: 500, max_output_bytes: 4096 },
      reproducer: { path: 'proof/repro.txt', format: 'text' },
      destination_guard: { installed: true },
    }
    assert.equal(assertValidProofConfig(config), config)
  }

  const baseWorker = {
    schema_version: '1.0.0',
    protocol: 'docker-proof-v1',
    runtime_path: CONTROLLER_DOCKER_RUNTIME,
    image: `sha256:${SHA}`,
    dependency_manifest_sha256: SHA,
    limits: {
      wall_time_ms: 30_000,
      docker_command_timeout_ms: 10_000,
      max_source_bytes: 1_048_576,
      max_output_bytes: 65_536,
      memory_bytes: 268_435_456,
      cpus: 1,
      pids: 64,
      nofile: 256,
      tmpfs_bytes: 16_777_216,
    },
  }

  for (const runtimePath of [
    CONTROLLER_DOCKER_RUNTIME,
    '/usr/bin/docker',
    '/opt/homebrew/bin/docker',
    '/usr/local/bin/docker',
    'C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe',
  ]) {
    assert.equal(isValidDockerRuntimePath(runtimePath), true, runtimePath)
    const normalized = normalizeProofWorkerConfig({ ...baseWorker, runtime_path: runtimePath })
    assert.equal(normalized.runtime_path, runtimePath)
    const createArgs = buildProofDockerCreateArgs(normalized, 'rta-proof-1234567890')
    assert.equal(createArgs.includes('--network=none'), true)
  }

  for (const badRuntimePath of [
    'docker',
    './docker',
    '//remote/share/docker',
    '\\\\remote\\share\\docker.exe',
    '/usr/local/../bin/docker',
    '/usr/bin/docker/',
  ]) {
    assert.equal(isValidDockerRuntimePath(badRuntimePath), false, badRuntimePath)
    assert.throws(() => normalizeProofWorkerConfig({ ...baseWorker, runtime_path: badRuntimePath }))
  }
})
