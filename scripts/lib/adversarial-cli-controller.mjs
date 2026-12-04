import { createHash } from 'node:crypto'
import {
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { fileURLToPath } from 'node:url'
import { TextDecoder } from 'node:util'
import Ajv2020 from 'ajv/dist/2020.js'
import fc from 'fast-check'
import { openAdversarialCampaignLedger } from './adversarial-campaign-ledger.mjs'
import {
  assertPlanWithinCurrentScope,
  assertValidAdversarialCurrentScope,
  canonicalAdversarialCurrentScope,
  digestAdversarialCurrentScope,
} from './adversarial-cli-contracts.mjs'
import {
  executeAdversarialCampaign,
  expandDeterministicGeneratorActions,
} from './adversarial-runtime.mjs'
import { createAdversarialScopeRequest } from './adversarial-scope-contracts.mjs'
import {
  digestAdversarialPlan,
  L3_PREFLIGHT_FLAGS,
} from './adversarial-validation-contracts.mjs'
import { runStructuredFuzz } from './fuzz-strategy.mjs'
import {
  MAX_INGRESS_AGE_MS,
  verifyBoundOperatorAuthorization,
} from './operator-authorization.mjs'
import { stableJson } from './run-engine.mjs'

const MANIFEST_SCHEMA_URL = new URL(
  '../../schemas/adversarial-controller-enrollment.schema.json',
  import.meta.url,
)
const MAX_CONTROLLER_DOCUMENT_BYTES = 1024 * 1024
const ENROLLMENT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$/

const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
  strictRequired: false,
  strictTypes: false,
  validateFormats: false,
})
const validateManifest = ajv.compile(JSON.parse(
  readFileSync(fileURLToPath(MANIFEST_SCHEMA_URL), 'utf8'),
))

export class AdversarialCliControllerError extends Error {
  constructor(code, message, details = [], options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined)
    this.name = 'AdversarialCliControllerError'
    this.code = code
    this.details = details
  }
}

function fail(code, message, details = [], options = {}) {
  throw new AdversarialCliControllerError(code, message, details, options)
}

function canonicalJson(value) {
  const rendered = stableJson(value, 0)
  return rendered.endsWith('\n') ? rendered.slice(0, -1) : rendered
}

function deepFreezeJson(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreezeJson(child)
    Object.freeze(value)
  }
  return value
}

function assertPlainControllerJson(root, label) {
  const activeAncestors = new WeakSet()
  const stack = [{ value: root, depth: 0 }]
  let nodes = 0
  while (stack.length > 0) {
    const { value, depth, exit } = stack.pop()
    if (exit) {
      activeAncestors.delete(value)
      continue
    }
    nodes += 1
    if (nodes > 20_000 || depth > 32) {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', `${label} exceeds JSON depth or node limits`)
    }
    if (value === null || typeof value === 'string' || typeof value === 'boolean') continue
    if (typeof value === 'number' && Number.isFinite(value)) continue
    if (typeof value !== 'object') {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', `${label} contains non-JSON data`)
    }
    if (activeAncestors.has(value)) {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', `${label} contains a cycle`)
    }
    activeAncestors.add(value)
    stack.push({ value, depth, exit: true })
    const isArray = Array.isArray(value)
    const prototype = Object.getPrototypeOf(value)
    if ((!isArray && prototype !== Object.prototype && prototype !== null)
      || (isArray && prototype !== Array.prototype)
      || Object.getOwnPropertySymbols(value).length > 0) {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', `${label} must contain only plain JSON data`)
    }
    for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
      if (isArray && key === 'length') continue
      if (!descriptor.enumerable || 'get' in descriptor || 'set' in descriptor) {
        fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', `${label} contains a hidden or accessor property`)
      }
      stack.push({ value: descriptor.value, depth: depth + 1 })
    }
  }
}

function snapshotControllerPlan(value) {
  assertPlainControllerJson(value, 'adversarial plan')
  try {
    const rendered = canonicalJson(value)
    if (Buffer.byteLength(rendered, 'utf8') > MAX_CONTROLLER_DOCUMENT_BYTES) {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', 'adversarial plan exceeds its controller byte limit')
    }
    const snapshot = JSON.parse(rendered)
    if (canonicalJson(snapshot) !== rendered) {
      fail('ADVERSARIAL_PLAN_SNAPSHOT_INVALID', 'adversarial plan changed during controller ingress')
    }
    return deepFreezeJson(snapshot)
  } catch (cause) {
    if (cause instanceof AdversarialCliControllerError) throw cause
    fail(
      'ADVERSARIAL_PLAN_SNAPSHOT_INVALID',
      'controller execution requires one JSON-serializable plan snapshot',
      [],
      { cause },
    )
  }
}

function digestJson(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex')
}

function parseCurrentTime(value) {
  const current = value instanceof Date ? new Date(value.valueOf()) : new Date(value)
  if (Number.isNaN(current.valueOf())) {
    fail('ADVERSARIAL_CONTROLLER_TIME_INVALID', 'controller operation requires a real current time')
  }
  return current.valueOf()
}

function schemaErrors(errors = []) {
  return errors.map((error) => ({
    code: `SCHEMA_${String(error.keyword).toUpperCase()}`,
    instancePath: error.instancePath || '/',
    message: error.message ?? 'schema validation failed',
    params: error.params,
  }))
}

function assertCanonicalControllerFile(path, label, maxBytes = MAX_CONTROLLER_DOCUMENT_BYTES) {
  let stat
  try {
    stat = lstatSync(path)
  } catch (cause) {
    fail('ADVERSARIAL_CONTROLLER_ARTIFACT_UNAVAILABLE', `${label} is unavailable`, [], { cause })
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    fail('ADVERSARIAL_CONTROLLER_ARTIFACT_INVALID', `${label} must be a regular non-symlink file`)
  }
  if (stat.size > maxBytes) {
    fail('ADVERSARIAL_CONTROLLER_ARTIFACT_LIMIT', `${label} exceeds its byte limit`)
  }
  let rawBytes
  let parsed
  try {
    rawBytes = readFileSync(path)
    const rawText = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes)
    parsed = JSON.parse(rawText)
  } catch (cause) {
    fail('ADVERSARIAL_CONTROLLER_ARTIFACT_INVALID', `${label} is not valid JSON`, [], { cause })
  }
  if (!rawBytes.equals(Buffer.from(canonicalJson(parsed), 'utf8'))) {
    fail(
      'ADVERSARIAL_CONTROLLER_ARTIFACT_NOT_CANONICAL',
      `${label} must use exact canonical JSON bytes`,
    )
  }
  return Object.freeze(parsed)
}

function assertDirectoryInside(root, path, label) {
  const rootReal = realpathSync(root)
  const pathReal = realpathSync(path)
  const rel = relative(rootReal, pathReal)
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    fail('ADVERSARIAL_CONTROLLER_PATH_INVALID', `${label} escaped the trusted controller root`)
  }
  if (!lstatSync(path).isDirectory() || lstatSync(path).isSymbolicLink()) {
    fail('ADVERSARIAL_CONTROLLER_PATH_INVALID', `${label} must be a regular directory`)
  }
  return pathReal
}

function assertManifest(value, enrollmentId) {
  if (!validateManifest(value)) {
    fail('ADVERSARIAL_ENROLLMENT_INVALID', 'controller enrollment manifest is invalid', schemaErrors(validateManifest.errors))
  }
  if (value.enrollment_id !== enrollmentId) {
    fail('ADVERSARIAL_ENROLLMENT_ID_MISMATCH', 'controller enrollment identifier does not match its directory')
  }
  if (value.status !== 'ACTIVE') {
    fail('ADVERSARIAL_ENROLLMENT_INACTIVE', `controller enrollment is ${value.status}`)
  }
  return value
}

function loadEnrollment({
  trustedControllerRoot,
  enrollmentId,
}) {
  if (typeof trustedControllerRoot !== 'string' || !isAbsolute(trustedControllerRoot)) {
    fail('ADVERSARIAL_CONTROLLER_ROOT_INVALID', 'trusted controller root must be an absolute host-provided path')
  }
  if (!ENROLLMENT_ID_PATTERN.test(enrollmentId ?? '')) {
    fail('ADVERSARIAL_ENROLLMENT_ID_INVALID', 'enrollment id contains unsafe path characters')
  }
  const root = resolve(trustedControllerRoot)
  const enrollmentsRoot = join(root, 'enrollments')
  const directory = join(enrollmentsRoot, enrollmentId)
  try {
    assertDirectoryInside(root, enrollmentsRoot, 'controller enrollment registry')
    assertDirectoryInside(enrollmentsRoot, directory, 'controller enrollment')
  } catch (error) {
    if (error instanceof AdversarialCliControllerError) throw error
    fail('ADVERSARIAL_ENROLLMENT_UNAVAILABLE', 'controller enrollment is unavailable', [], { cause: error })
  }

  const manifest = assertManifest(
    assertCanonicalControllerFile(join(directory, 'manifest.json'), 'controller enrollment manifest'),
    enrollmentId,
  )
  const scope = assertCanonicalControllerFile(join(directory, 'scope.json'), 'controller current scope')
  assertValidAdversarialCurrentScope(scope)
  if (digestAdversarialCurrentScope(scope) !== manifest.scope_sha256) {
    fail('ADVERSARIAL_ENROLLMENT_SCOPE_DIGEST_MISMATCH', 'current scope does not match the controller enrollment manifest')
  }
  if (scope.engagement_id !== manifest.engagement_id) {
    fail('ADVERSARIAL_ENROLLMENT_BINDING_MISMATCH', 'controller scope does not bind the enrolled engagement')
  }
  return Object.freeze({ manifest, scope, directory })
}

function assertExactObjectFields(value, fields, label) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `${label} must be an object`)
  }
  const actual = Object.keys(value).sort()
  const expected = [...fields].sort()
  if (canonicalJson(actual) !== canonicalJson(expected)) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `${label} contains missing or unknown fields`)
  }
}

function buildFuzzHarness(parameters) {
  assertExactObjectFields(parameters, [
    'arbitrary',
    'max_counterexample_bytes',
    'num_runs',
    'property',
    'seed',
    'timeout_ms',
  ], 'structured-fuzz parameters')
  if (!Number.isInteger(parameters.seed) || parameters.seed < -2147483648 || parameters.seed > 2147483647) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz seed must be a signed 32-bit integer')
  }
  if (!Number.isInteger(parameters.num_runs) || parameters.num_runs < 1 || parameters.num_runs > 100_000) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz num_runs must be between 1 and 100000')
  }
  if (!Number.isInteger(parameters.timeout_ms) || parameters.timeout_ms < 1 || parameters.timeout_ms > 900_000) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz timeout_ms is invalid')
  }
  if (!Number.isInteger(parameters.max_counterexample_bytes)
    || parameters.max_counterexample_bytes < 64
    || parameters.max_counterexample_bytes > 16 * 1024 * 1024) {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz counterexample limit is invalid')
  }

  let arbitrary
  if (parameters.arbitrary?.kind === 'integer') {
    assertExactObjectFields(parameters.arbitrary, ['kind', 'max', 'min'], 'integer arbitrary')
    if (!Number.isSafeInteger(parameters.arbitrary.min)
      || !Number.isSafeInteger(parameters.arbitrary.max)
      || parameters.arbitrary.min > parameters.arbitrary.max) {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'integer arbitrary bounds are invalid')
    }
    arbitrary = fc.integer({ min: parameters.arbitrary.min, max: parameters.arbitrary.max })
  } else if (parameters.arbitrary?.kind === 'json-value') {
    assertExactObjectFields(parameters.arbitrary, ['kind'], 'JSON arbitrary')
    arbitrary = fc.jsonValue()
  } else {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz arbitrary kind is not built in')
  }

  let property
  if (parameters.property?.kind === 'integer-less-than') {
    assertExactObjectFields(parameters.property, ['kind', 'value'], 'integer property')
    if (parameters.arbitrary.kind !== 'integer' || !Number.isSafeInteger(parameters.property.value)) {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'integer property requires integer data and threshold')
    }
    property = (value) => value < parameters.property.value
  } else if (parameters.property?.kind === 'integer-not-equal') {
    assertExactObjectFields(parameters.property, ['kind', 'value'], 'integer property')
    if (parameters.arbitrary.kind !== 'integer' || !Number.isSafeInteger(parameters.property.value)) {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'integer property requires integer data and comparison value')
    }
    property = (value) => value !== parameters.property.value
  } else if (parameters.property?.kind === 'json-canonical-roundtrip') {
    assertExactObjectFields(parameters.property, ['kind'], 'JSON property')
    if (parameters.arbitrary.kind !== 'json-value') {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'JSON roundtrip property requires JSON data')
    }
    property = (value) => canonicalJson(JSON.parse(JSON.stringify(value))) === canonicalJson(value)
  } else {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'structured-fuzz property kind is not built in')
  }
  return { arbitrary, property }
}

const structuredFuzzAdapter = Object.freeze({
  adapter_id: 'structured-fuzz/v1',
  target_kinds: Object.freeze(['repository', 'local_service']),
  operations: Object.freeze(['fuzz.structured']),
  validateAction(action, plan) {
    if (action.operation !== 'fuzz.structured') {
      fail('ADVERSARIAL_ADAPTER_OPERATION_UNSUPPORTED', `operation ${action.operation} is not supported by structured-fuzz/v1`)
    }
    const harness = buildFuzzHarness(action.parameters)
    if (action.parameters.timeout_ms > plan.limits.max_action_time_ms) {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'fuzz timeout exceeds the sealed action timeout')
    }
    return harness
  },
  async dispatch(action, plan) {
    const harness = this.validateAction(action, plan)
    const result = await runStructuredFuzz({
      executionDomain: plan.target.kind,
      arbitrary: harness.arbitrary,
      property: harness.property,
      seed: action.parameters.seed,
      numRuns: action.parameters.num_runs,
      timeoutMs: action.parameters.timeout_ms,
      maxCounterexampleBytes: action.parameters.max_counterexample_bytes,
    })
    return {
      schema_version: '1.0.0',
      kind: 'red-team-audit/structured-fuzz-observation',
      action_id: action.action_id,
      result,
      output_bytes: Buffer.byteLength(canonicalJson(result), 'utf8'),
      escalation_triggers: [],
    }
  },
})

const ALLOWED_HTTP_METHODS = new Set([
  'HEAD',
  'GET',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])
const SAFE_HTTP_METHODS = new Set(['HEAD', 'GET', 'OPTIONS'])
const MAX_HTTP_LIVE_BODY_BYTES = 65_536

function resolveHttpActionUrl(action, targetLocator) {
  let baseUrl
  try {
    baseUrl = new URL(targetLocator)
  } catch {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'HTTP target locator is not a valid absolute URL')
  }
  const params = action.parameters ?? {}
  if (typeof params.url === 'string' && params.url.length > 0) {
    let parsed
    try {
      parsed = new URL(params.url)
    } catch {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 parameters.url must be a valid absolute URL')
    }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username !== '' || parsed.password !== '' || parsed.hash !== '') {
      fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 parameters.url must be HTTP(S) without credentials or fragment')
    }
    return { baseUrl, resolvedUrl: parsed }
  }
  const rawPath = typeof params.path === 'string'
    ? params.path
    : typeof params.path_template === 'string'
      ? params.path_template
      : ''
  let resolvedUrl
  try {
    resolvedUrl = rawPath === '' ? new URL(baseUrl.href) : new URL(rawPath, baseUrl.origin)
  } catch {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 path could not be resolved against target origin')
  }
  if (!['http:', 'https:'].includes(resolvedUrl.protocol) || resolvedUrl.username !== '' || resolvedUrl.password !== '' || resolvedUrl.hash !== '') {
    fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 resolved URL must not carry credentials or fragment')
  }
  return { baseUrl, resolvedUrl }
}

function isUrlWithinLocatorBoundary(resolvedUrl, baseUrl) {
  if (resolvedUrl.origin !== baseUrl.origin) return false
  const basePath = baseUrl.pathname === '' ? '/' : baseUrl.pathname
  if (basePath === '/') return true
  const trimmedBase = basePath.endsWith('/') && basePath.length > 1
    ? basePath.slice(0, -1)
    : basePath
  return resolvedUrl.pathname === trimmedBase
    || resolvedUrl.pathname.startsWith(`${trimmedBase}/`)
}

async function readBoundedResponseBytes(response, maxBytes) {
  const limit = Math.max(1, Math.min(maxBytes, MAX_HTTP_LIVE_BODY_BYTES))
  if (!response?.body || typeof response.body.getReader !== 'function') {
    const raw = typeof response?.text === 'function' ? await response.text() : ''
    const buf = Buffer.from(raw, 'utf8')
    return {
      bytes: buf.length > limit ? buf.subarray(0, limit) : buf,
      truncated: buf.length > limit,
    }
  }
  const reader = response.body.getReader()
  const chunks = []
  let total = 0
  let truncated = false
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      const chunk = Buffer.from(value)
      if (total + chunk.length > limit) {
        const keep = limit - total
        if (keep > 0) {
          chunks.push(chunk.subarray(0, keep))
          total += keep
        }
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }
      chunks.push(chunk)
      total += chunk.length
    }
  } finally {
    reader.releaseLock()
  }
  return {
    bytes: Buffer.concat(chunks, total),
    truncated,
  }
}

function createHttpLiveAdapter(transport = fetch) {
  return Object.freeze({
    adapter_id: 'http-live/v1',
    target_kinds: Object.freeze(['live', 'local_service']),
    operations: Object.freeze(['http.request']),
    validateAction(action, plan) {
      if (action.operation !== 'http.request') {
        fail('ADVERSARIAL_ADAPTER_OPERATION_UNSUPPORTED', `operation ${action.operation} is not supported by http-live/v1`)
      }
      const params = action.parameters
      if (params === null || typeof params !== 'object' || Array.isArray(params)) {
        fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 parameters must be an object')
      }
      const allowedKeys = new Set(['method', 'path', 'path_template', 'url', 'headers', 'body', 'timeout_ms'])
      for (const key of Object.keys(params)) {
        if (!allowedKeys.has(key)) {
          fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `http-live/v1 parameters contains unsupported field ${key}`)
        }
      }
      const method = String(params.method ?? 'GET').toUpperCase()
      if (!ALLOWED_HTTP_METHODS.has(method)) {
        fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `unsupported HTTP method ${method}`)
      }
      if (plan.risk_class === 'READ_ONLY' && !SAFE_HTTP_METHODS.has(method)) {
        fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `READ_ONLY plan cannot send mutating HTTP method ${method}`)
      }
      if (params.timeout_ms !== undefined) {
        if (!Number.isInteger(params.timeout_ms) || params.timeout_ms < 1 || params.timeout_ms > plan.limits.max_action_time_ms) {
          fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 timeout_ms must be between 1 and plan.limits.max_action_time_ms')
        }
      }
      if (params.headers !== undefined) {
        if (params.headers === null || typeof params.headers !== 'object' || Array.isArray(params.headers)) {
          fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 headers must be an object')
        }
        for (const [headerName, headerValue] of Object.entries(params.headers)) {
          if (typeof headerValue !== 'string' || /[\r\n\0]/.test(headerName) || /[\r\n\0]/.test(headerValue)) {
            fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `invalid HTTP header ${headerName}`)
          }
          if (['host', 'x-original-url', 'x-rewrite-url', 'x-forwarded-host'].includes(headerName.toLowerCase())) {
            fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', `routing override header ${headerName} is forbidden`)
          }
        }
      }
      if (params.body !== undefined && typeof params.body !== 'string') {
        fail('ADVERSARIAL_ADAPTER_INPUT_INVALID', 'http-live/v1 body must be a string when present')
      }
      return resolveHttpActionUrl(action, plan.target.locator)
    },
    async dispatch(action, plan, runtimeContext = {}) {
      const { baseUrl, resolvedUrl } = this.validateAction(action, plan)
      if (!isUrlWithinLocatorBoundary(resolvedUrl, baseUrl)) {
        fail('ADVERSARIAL_TARGET_OUTSIDE_SCOPE', `resolved URL ${resolvedUrl.href} escapes target locator ${baseUrl.href}`)
      }
      const method = String(action.parameters.method ?? 'GET').toUpperCase()
      const timeoutMs = Math.min(
        action.parameters.timeout_ms ?? plan.limits.max_action_time_ms,
        plan.limits.max_action_time_ms,
      )
      const signals = [AbortSignal.timeout(timeoutMs)]
      if (runtimeContext.signal) signals.push(runtimeContext.signal)
      const signal = typeof AbortSignal.any === 'function' ? AbortSignal.any(signals) : signals[0]

      const headers = { ...(action.parameters.headers ?? {}) }
      const init = {
        method,
        headers,
        redirect: 'manual',
        signal,
      }
      if (action.parameters.body !== undefined && !['GET', 'HEAD'].includes(method)) {
        init.body = action.parameters.body
      }
      const response = await transport(resolvedUrl.href, init)
      const maxOutputBytes = Math.min(
        runtimeContext.max_output_bytes ?? plan.limits.max_output_bytes,
        MAX_HTTP_LIVE_BODY_BYTES,
      )
      const { bytes, truncated } = await readBoundedResponseBytes(response, maxOutputBytes)
      const responseHeaders = {}
      if (response?.headers && typeof response.headers.entries === 'function') {
        for (const [k, v] of response.headers.entries()) {
          responseHeaders[String(k).toLowerCase()] = String(v).slice(0, 512)
        }
      }
      const observationBody = {
        status_code: Number(response?.status ?? 0),
        url: resolvedUrl.href,
        headers: responseHeaders,
        body_preview: bytes.toString('utf8'),
        body_truncated: truncated,
      }
      const serializedBytes = Buffer.byteLength(canonicalJson(observationBody), 'utf8')
      return {
        schema_version: '1.0.0',
        kind: 'red-team-audit/http-live-observation',
        action_id: action.action_id,
        status: 'OBSERVED',
        result: observationBody,
        output_bytes: Math.min(Math.max(1, bytes.length || serializedBytes), maxOutputBytes),
        escalation_triggers: [],
      }
    },
  })
}

export const BUILT_IN_ADVERSARIAL_ADAPTER_IDS = Object.freeze([
  'structured-fuzz/v1',
  'http-live/v1',
])

function resolveBuiltInAdapter(plan, enrollment, { transport = fetch } = {}) {
  if (!enrollment.manifest.allowed_adapters.includes(plan.strategy_id)) {
    fail('ADVERSARIAL_ADAPTER_NOT_ENROLLED', 'plan strategy is not enrolled by the trusted controller')
  }
  const adapter = plan.strategy_id === structuredFuzzAdapter.adapter_id
    ? structuredFuzzAdapter
    : plan.strategy_id === 'http-live/v1'
      ? createHttpLiveAdapter(transport)
      : null
  if (!adapter) {
    fail('ADVERSARIAL_ADAPTER_UNAVAILABLE', 'no built-in adapter implements the enrolled strategy')
  }
  if (!adapter.target_kinds.includes(plan.target.kind)) {
    fail(
      plan.target.kind === 'live'
        ? 'ADVERSARIAL_LIVE_ADAPTER_UNAVAILABLE'
        : 'ADVERSARIAL_ADAPTER_TARGET_UNSUPPORTED',
      plan.target.kind === 'live'
        ? 'the verified operator statement was accepted as the authority fact, but generic live dispatch is technically unavailable because no trusted transport/provider adapter is enrolled; reauthorization cannot activate a missing route'
        : `adapter does not support target kind ${plan.target.kind}`,
    )
  }
  if (Array.isArray(plan.actions)) {
    for (const action of plan.actions) adapter.validateAction(action, plan)
  } else if (plan.generator !== undefined) {
    const generated = expandDeterministicGeneratorActions(plan)
    for (const action of generated) adapter.validateAction(action, plan)
  } else if (plan.autonomy_profile !== 'L3_MAXIMUM_AUTHORIZED') {
    fail(
      'ADVERSARIAL_EXECUTION_SHAPE_UNSUPPORTED',
      'the built-in CLI adapter requires exact actions, a deterministic generator, or an L3 campaign envelope',
    )
  }
  return adapter
}

function writeCanonicalControllerFileSync(path, content) {
  let fd = null
  try {
    fd = openSync(path, 'wx', 0o600)
    writeFileSync(fd, content, 'utf8')
    fsyncSync(fd)
    closeSync(fd)
    fd = null
  } catch (cause) {
    if (fd !== null) closeSync(fd)
    if (cause?.code === 'EEXIST') {
      fail('ADVERSARIAL_ENROLLMENT_EXISTS', `enrollment file already exists: ${path}`)
    }
    fail('ADVERSARIAL_ENROLLMENT_WRITE_FAILED', 'could not write controller enrollment artifact', [], { cause })
  }
}

export function enrollAdversarialController({
  trustedControllerRoot,
  enrollmentId,
  scope,
  allowedAdapters,
} = {}) {
  if (typeof trustedControllerRoot !== 'string' || !isAbsolute(trustedControllerRoot)) {
    fail('ADVERSARIAL_CONTROLLER_ROOT_INVALID', 'trusted controller root must be an absolute host-provided path')
  }
  if (!ENROLLMENT_ID_PATTERN.test(enrollmentId ?? '')) {
    fail('ADVERSARIAL_ENROLLMENT_ID_INVALID', 'enrollment id contains unsafe path characters')
  }
  assertPlainControllerJson(scope, 'current scope')
  assertValidAdversarialCurrentScope(scope)
  const adapters = Array.isArray(allowedAdapters) && allowedAdapters.length > 0
    ? [...new Set(allowedAdapters)]
    : [...scope.allowed_strategy_ids]

  const root = resolve(trustedControllerRoot)
  const enrollmentsRoot = join(root, 'enrollments')
  mkdirSync(enrollmentsRoot, { recursive: true, mode: 0o700 })
  assertDirectoryInside(root, enrollmentsRoot, 'controller enrollment registry')

  const directory = join(enrollmentsRoot, enrollmentId)
  try {
    mkdirSync(directory, { recursive: false, mode: 0o700 })
  } catch (cause) {
    if (cause?.code === 'EEXIST') {
      fail('ADVERSARIAL_ENROLLMENT_EXISTS', `controller enrollment ${enrollmentId} already exists`)
    }
    fail('ADVERSARIAL_ENROLLMENT_WRITE_FAILED', 'could not create controller enrollment directory', [], { cause })
  }
  assertDirectoryInside(enrollmentsRoot, directory, 'controller enrollment')

  const scopeSha256 = digestAdversarialCurrentScope(scope)
  const manifest = {
    schema_version: '1.0.0',
    kind: 'red-team-audit/adversarial-controller-enrollment',
    enrollment_id: enrollmentId,
    engagement_id: scope.engagement_id,
    status: 'ACTIVE',
    scope_sha256: scopeSha256,
    allowed_adapters: adapters,
  }
  assertManifest(manifest, enrollmentId)
  writeCanonicalControllerFileSync(join(directory, 'scope.json'), canonicalAdversarialCurrentScope(scope))
  writeCanonicalControllerFileSync(join(directory, 'manifest.json'), canonicalJson(manifest))

  return Object.freeze({
    status: manifest.status,
    enrollment_id: enrollmentId,
    engagement_id: scope.engagement_id,
    scope_sha256: scopeSha256,
    allowed_adapters: [...adapters],
    directory,
  })
}

export function inspectControllerEnrollment({ trustedControllerRoot, enrollmentId, now = new Date() } = {}) {
  const enrollment = loadEnrollment({ trustedControllerRoot, enrollmentId })
  const current = parseCurrentTime(now)
  let scopeStatus = 'CURRENT'
  if (current < Date.parse(enrollment.scope.validity.not_before)) scopeStatus = 'NOT_YET_VALID'
  if (current >= Date.parse(enrollment.scope.validity.not_after)) scopeStatus = 'EXPIRED'
  return Object.freeze({
    status: enrollment.manifest.status,
    enrollment_id: enrollment.manifest.enrollment_id,
    engagement_id: enrollment.manifest.engagement_id,
    scope_sha256: enrollment.manifest.scope_sha256,
    scope_status: scopeStatus,
    allowed_adapters: [...enrollment.manifest.allowed_adapters],
  })
}

function buildDefaultEnvelopeProposer(plan, adapter) {
  const envelope = plan.campaign_envelope
  const maxCount = Math.min(plan.limits.max_actions, envelope.max_actions)
  return async (context) => {
    const index = context.considered_actions
    if (index >= maxCount) return null
    const operation = envelope.allowed_operations[0]
    const actionCategory = envelope.allowed_action_categories[0]
    const strategyFamily = envelope.allowed_strategy_families[0]
    const purpose = index === 0 && maxCount > 1 ? 'control' : 'attack'
    const parameters = adapter.adapter_id === 'http-live/v1'
      ? { method: 'GET', timeout_ms: Math.min(1_000, plan.limits.max_action_time_ms) }
      : {
          seed: 424242 + index,
          num_runs: 10,
          timeout_ms: Math.min(1_000, plan.limits.max_action_time_ms),
          max_counterexample_bytes: 4_096,
          arbitrary: { kind: 'integer', min: -10, max: 10 },
          property: { kind: 'integer-less-than', value: 11 },
        }
    return {
      action_id: `action:l3-envelope-${index}`,
      branch_id: 'branch:l3-envelope',
      chain_depth: 1,
      purpose,
      action_category: actionCategory,
      operation,
      strategy_family: strategyFamily,
      parameters,
    }
  }
}

export async function executeEnrolledAdversarialCampaign({
  trustedControllerRoot,
  enrollmentId,
  plan,
  approval,
  operatorAuthorization,
  now = new Date(),
  maxAgeMs = MAX_INGRESS_AGE_MS,
  transport = fetch,
  checkpoint: inputCheckpoint,
  proposeNextAction: inputProposeNextAction,
  runtimePreflight: inputRuntimePreflight,
  isAuthorizationRevoked: inputIsAuthorizationRevoked,
  isOperatorStopRequested: inputIsOperatorStopRequested,
  clock: legacyClock,
  wallClock: inputWallClock,
  monotonicClock: inputMonotonicClock,
} = {}) {
  if (approval !== undefined && approval !== null) {
    fail(
      'ADVERSARIAL_SIGNED_APPROVAL_RETIRED',
      'legacy signed approval execution is retired; provide one operator authorization declaration',
    )
  }
  if (operatorAuthorization === undefined || operatorAuthorization === null) {
    fail(
      'ADVERSARIAL_AUTHORIZATION_REQUIRED',
      'execution requires one operator authorization declaration',
    )
  }
  const wallClock = inputWallClock ?? legacyClock ?? (() => Date.now())
  const monotonicClock = inputMonotonicClock ?? legacyClock ?? (() => performance.now())
  const campaignPlan = snapshotControllerPlan(plan)
  const enrollment = loadEnrollment({
    trustedControllerRoot,
    enrollmentId,
  })
  const enrolledManifestSha256 = digestJson(enrollment.manifest)
  assertPlanWithinCurrentScope({ plan: campaignPlan, currentScope: enrollment.scope, now })
  if (campaignPlan.engagement_id !== enrollment.manifest.engagement_id) {
    fail('ADVERSARIAL_ENROLLMENT_ENGAGEMENT_MISMATCH', 'plan is not part of the enrolled engagement')
  }
  const planSha256 = digestAdversarialPlan(campaignPlan)
  const operatorAuthorizationReceipt = verifyBoundOperatorAuthorization({
    value: operatorAuthorization,
    planSha256,
    scopeRevisionSha256: campaignPlan.scope_revision_sha256,
    target: campaignPlan.target,
    now,
    notBefore: enrollment.scope.validity.not_before,
    notAfter: enrollment.scope.validity.not_after,
    maxAgeMs,
    fail: (code, message) => fail(`ADVERSARIAL_OPERATOR_AUTHORIZATION_${code}`, message),
  })
  const adapter = resolveBuiltInAdapter(campaignPlan, enrollment, { transport })

  const isLive = campaignPlan.target.kind === 'live'
  const isL3 = campaignPlan.autonomy_profile === 'L3_MAXIMUM_AUTHORIZED'
  const requiresAuthorization = isLive || isL3
  let trustedCampaignLedger
  if (requiresAuthorization) {
    const ledgersParent = join(resolve(trustedControllerRoot), 'ledgers', enrollmentId)
    mkdirSync(ledgersParent, { recursive: true, mode: 0o700 })
    const ledgerDirectory = join(
      ledgersParent,
      `${planSha256}-${operatorAuthorizationReceipt.authorization_sha256.slice(0, 16)}`,
    )
    trustedCampaignLedger = await openAdversarialCampaignLedger({
      directory: ledgerDirectory,
      binding: {
        plan_sha256: planSha256,
        authorization_id: operatorAuthorizationReceipt.authorization_reference,
        authorization_sha256: operatorAuthorizationReceipt.authorization_sha256,
        scope_revision_sha256: campaignPlan.scope_revision_sha256,
      },
    })
  }

  const classifyAction = requiresAuthorization
    ? async (action) => {
        let resolvedTarget = structuredClone(campaignPlan.target)
        let effects = ['READ_ONLY_OBSERVATION']
        if (adapter.adapter_id === 'http-live/v1') {
          const { baseUrl, resolvedUrl } = resolveHttpActionUrl(action, campaignPlan.target.locator)
          const method = String(action.parameters?.method ?? 'GET').toUpperCase()
          if (!SAFE_HTTP_METHODS.has(method)) effects = ['STATE_CHANGE']
          if (!isUrlWithinLocatorBoundary(resolvedUrl, baseUrl)) {
            resolvedTarget = {
              kind: campaignPlan.target.kind,
              target_id: 'target:outside-enrolled-locator',
              locator: resolvedUrl.href,
              identity_sha256: createHash('sha256').update(resolvedUrl.href).digest('hex'),
            }
          }
        }
        const defaultFamily = campaignPlan.campaign_envelope?.allowed_strategy_families?.[0]
          ?? enrollment.scope.allowed_strategy_families[0]
          ?? (adapter.adapter_id === 'http-live/v1' ? 'http-live' : 'structured-fuzz')
        return {
          resolved_target: resolvedTarget,
          anticipated_effects: effects,
          strategy_family: action.strategy_family ?? defaultFamily,
          candidate_context: {
            target: structuredClone(resolvedTarget),
            operation: action.operation,
            action_category: action.action_category,
            risk_class: campaignPlan.risk_class,
          },
        }
      }
    : undefined

  const scopeAuthorize = requiresAuthorization
    ? async (action, context) => {
        const currentEnrollment = loadEnrollment({
          trustedControllerRoot,
          enrollmentId,
        })
        const scopeRevisionSha256 = digestAdversarialCurrentScope(currentEnrollment.scope)
        const currentWallMs = wallClock()
        const inTimeWindow = currentWallMs >= Date.parse(currentEnrollment.scope.validity.not_before)
          && currentWallMs < Date.parse(currentEnrollment.scope.validity.not_after)
        const targetMatches = canonicalJson(context.resolved_target) === canonicalJson(campaignPlan.target)
          && currentEnrollment.scope.targets.some((t) => canonicalJson(t) === canonicalJson(context.resolved_target))
        const allowedOp = currentEnrollment.scope.allowed_operations.includes(action.operation)
        const allowedCat = currentEnrollment.scope.allowed_action_categories.includes(action.action_category)
        const allowedRisk = currentEnrollment.scope.allowed_risk_classes.includes(campaignPlan.risk_class)
        const withinScope = inTimeWindow && targetMatches && allowedOp && allowedCat && allowedRisk
        return {
          action_sha256: context.action_sha256,
          authorization_id: context.authorization_receipt.authorization_id,
          candidate_facts_sha256: context.candidate_facts_sha256,
          effect_classification: {
            complete: true,
            effects: [...context.effect_classification.effects],
          },
          plan_sha256: planSha256,
          risk_class: campaignPlan.risk_class,
          scope_revision_sha256: scopeRevisionSha256,
          status: withinScope ? 'AUTHORIZED' : 'DENIED',
          target: structuredClone(context.resolved_target),
        }
      }
    : undefined

  const scopeRequestBuilder = requiresAuthorization
    ? (candidate, context) => {
        const requestedAtIso = new Date(wallClock()).toISOString()
        const targetKindForDelta = campaignPlan.target.kind === 'live'
          ? 'live_service'
          : campaignPlan.target.kind
        return createAdversarialScopeRequest({
          requestId: `scope-req:${candidate.action.action_id.replace(/[^A-Za-z0-9._:-]/g, '-')}`.slice(0, 120),
          engagementId: campaignPlan.engagement_id,
          requestedAt: requestedAtIso,
          baseScopeRevision: 1,
          baseScopeSha256: context.scope_revision_sha256,
          delta: {
            targets: {
              add: [{
                target_id: context.resolved_target?.target_id ?? campaignPlan.target.target_id,
                kind: targetKindForDelta,
                locator: context.resolved_target?.locator ?? campaignPlan.target.locator,
                identity_sha256: context.resolved_target?.identity_sha256 ?? campaignPlan.target.identity_sha256,
              }],
              remove: [],
            },
            paths: { add: [], remove: [] },
            methods: { add: [], remove: [] },
            strategy_families: { add: [], remove: [] },
            data_classes: { add: [], remove: [] },
            impact_permissions: { add: [], remove: [] },
            limits: { add: [], remove: [] },
            validity: { add: [], remove: [] },
          },
          rationale: `Concrete action ${candidate.action.action_id} requires explicit scope expansion (${candidate.reason}).`,
          blockedObjective: `Execute action ${candidate.action.action_id} for plan ${campaignPlan.plan_id}.`,
          discoveryEvidence: [
            { evidence_id: `blocked-action:${candidate.action.action_id}`.slice(0, 120), sha256: context.action_sha256 },
          ],
          expectedRisk: `Bounded ${campaignPlan.risk_class} validation action.`,
          sideEffects: 'Bounded controller-monitored validation traffic.',
          cleanupPlan: 'No persistent state created or controller-recorded rollback applies.',
          eligibleActionPlan: `Dispatch ${candidate.action.operation} within expanded target perimeter.`,
          attackPlanSha256: context.plan_sha256,
        })
      }
    : undefined

  const checkpoint = (isL3 || (isLive && campaignPlan.autonomy_profile === 'L2_SUPERVISED'))
    ? (inputCheckpoint ?? (async (record) => ({
        decision: 'CONTINUE',
        plan_sha256: record.plan_sha256,
        authorization_id: record.authorization_id,
        scope_revision_sha256: record.scope_revision_sha256,
        actions_used: record.actions_used,
        ...(record.kind === 'red-team-audit/adversarial-supervised-phase-checkpoint'
          ? {
              next_phase: record.next_phase,
              next_action_sha256: record.next_action_sha256,
            }
          : {}),
      })))
    : undefined

  const runtimePreflight = isL3
    ? (inputRuntimePreflight ?? (() => Object.fromEntries(L3_PREFLIGHT_FLAGS.map((flag) => [flag, true]))))
    : undefined

  const isAuthorizationRevoked = requiresAuthorization
    ? (inputIsAuthorizationRevoked ?? (async () => {
        const current = loadEnrollment({ trustedControllerRoot, enrollmentId })
        return current.manifest.status !== 'ACTIVE'
      }))
    : undefined

  const isOperatorStopRequested = requiresAuthorization
    ? (inputIsOperatorStopRequested ?? (async () => existsSync(join(enrollment.directory, 'STOP'))))
    : undefined

  const proposeNextAction = isL3 && !Array.isArray(campaignPlan.actions) && campaignPlan.generator === undefined
    ? (inputProposeNextAction ?? buildDefaultEnvelopeProposer(campaignPlan, adapter))
    : inputProposeNextAction

  const result = await executeAdversarialCampaign({
    plan: campaignPlan,
    operatorAuthorizationReceipt,
    trustedCampaignLedger,
    runtimePreflight,
    classifyAction,
    scopeAuthorize,
    scopeRequestBuilder,
    checkpoint,
    isAuthorizationRevoked,
    isOperatorStopRequested,
    proposeNextAction,
    authorizationStartGraceMs: maxAgeMs,
    now,
    wallClock,
    monotonicClock,
    dispatch: async (action, runtimeContext) => {
      const actionNow = new Date(runtimeContext.controller_wall_time_ms)
      const currentEnrollment = loadEnrollment({
        trustedControllerRoot,
        enrollmentId,
      })
      assertPlanWithinCurrentScope({
        plan: campaignPlan,
        currentScope: currentEnrollment.scope,
        now: actionNow,
      })
      if (digestJson(currentEnrollment.manifest) !== enrolledManifestSha256) {
        fail('ADVERSARIAL_ENROLLMENT_CHANGED', 'controller enrollment changed after authorization verification')
      }
      return adapter.dispatch(action, campaignPlan, runtimeContext)
    },
  })
  return Object.freeze({
    ...result,
    plan_sha256: planSha256,
    operator_authorization_receipt: operatorAuthorizationReceipt,
    enrollment_id: enrollmentId,
    authorization_mode: 'CONTROLLER_OPERATOR_ATTESTED',
    adapter_id: adapter.adapter_id,
  })
}
