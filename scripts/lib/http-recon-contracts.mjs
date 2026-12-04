import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { isIP } from 'node:net'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import { stableJson } from './run-engine.mjs'
import {
  createHttpReconRequestHeaderDescriptor,
  resolveHttpReconRequestHeaders,
} from './http-recon-request-headers.mjs'

const ATTESTED_SCOPE_SCHEMA_URL = new URL(
  '../../schemas/http-recon-attested-scope.schema.json',
  import.meta.url,
)
const RUN_SCHEMA_URL = new URL('../../schemas/http-recon-run.schema.json', import.meta.url)
const OBSERVATION_SCHEMA_URL = new URL(
  '../../schemas/http-recon-observation.schema.json',
  import.meta.url,
)
export const OPERATOR_ATTESTED_AUTHORIZATION_STATEMENT =
  'I confirm that I am authorized to perform this exact bounded HTTP reconnaissance action.'

export const OPERATOR_ATTESTED_LIMITS = Object.freeze({
  max_probe_requests: 1,
  max_target_proof_requests: 0,
  max_target_proof_response_bytes: 0,
  request_timeout_ms: 10_000,
  max_response_bytes: 1_048_576,
  max_aggregate_response_bytes: 1_048_576,
  max_wall_time_ms: 900_000,
  min_interval_ms: 1_000,
  concurrency: 1,
})

export const CONTROLLER_DEPLOYMENT_POLICY_LIMITS = OPERATOR_ATTESTED_LIMITS

const CONTROLLER_POLICY_ADMISSION_FIELDS = Object.freeze([
  'policy_id',
  'policy_sha256',
  'target_id',
  'effect',
  'admitted_at',
  'revocation_check_id',
])

export const httpReconAttestedScopeSchema = JSON.parse(
  readFileSync(fileURLToPath(ATTESTED_SCOPE_SCHEMA_URL), 'utf8'),
)
export const httpReconRunSchema = JSON.parse(
  readFileSync(fileURLToPath(RUN_SCHEMA_URL), 'utf8'),
)
export const httpReconObservationSchema = JSON.parse(
  readFileSync(fileURLToPath(OBSERVATION_SCHEMA_URL), 'utf8'),
)

const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
  strictRequired: false,
  strictTypes: false,
  validateFormats: false,
})
for (const schema of [
  httpReconAttestedScopeSchema,
  httpReconRunSchema,
  httpReconObservationSchema,
]) {
  ajv.addSchema(schema)
}
const validateAttestedScopeSchema = ajv.getSchema(httpReconAttestedScopeSchema.$id)
const validateRunSchema = ajv.getSchema(httpReconRunSchema.$id)
const validateObservationSchema = ajv.getSchema(httpReconObservationSchema.$id)
const validateControllerPolicyAuthoritySchema = ajv.getSchema(
  `${httpReconRunSchema.$id}#/$defs/controllerDeploymentPolicyAuthorization`,
)
const validateControllerPolicyReceiptSchema = ajv.getSchema(
  `${httpReconRunSchema.$id}#/$defs/controllerDeploymentPolicyReceipt`,
)

export class HttpReconContractError extends Error {
  constructor(code, message, details = [], options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined)
    this.name = 'HttpReconContractError'
    this.code = code
    this.details = details
  }
}

function contractError(code, message, details, options) {
  return new HttpReconContractError(code, message, details, options)
}

function normalizeAjvErrors(errors = []) {
  return errors.map((error) => ({
    keyword: error.keyword,
    code: `SCHEMA_${String(error.keyword).toUpperCase()}`,
    instancePath: error.instancePath || '/',
    message: error.message ?? 'schema validation failed',
    params: error.params,
  }))
}

function assertSchema(validate, value, label) {
  if (!validate(value)) {
    throw contractError(
      'HTTP_RECON_SCHEMA_INVALID',
      `${label} violates its JSON schema`,
      normalizeAjvErrors(validate.errors),
    )
  }
  return value
}

export function canonicalJson(value) {
  const rendered = stableJson(value, 0)
  return rendered.endsWith('\n') ? rendered.slice(0, -1) : rendered
}

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

function parseExactTimestamp(value, label) {
  const timestamp = Date.parse(value)
  if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString() !== value) {
    throw contractError(
      'HTTP_RECON_TIME_INVALID',
      `${label} must be a real canonical UTC millisecond timestamp`,
    )
  }
  return timestamp
}

function ambiguousEncodedPath(value) {
  let current = value
  for (let pass = 0; pass < 8; pass += 1) {
    if (/%(?:2e|2f|5c)/iu.test(current)) return true
    if (!current.includes('%')) return false
    let decoded
    try { decoded = decodeURIComponent(current) } catch { return true }
    if (decoded === current) return false
    current = decoded
  }
  return current.includes('%')
}

function assertNoAmbiguousPath(url, label) {
  if (
    url.pathname.includes('\\')
    || ambiguousEncodedPath(url.pathname)
    || url.pathname.split('/').some((part) => part === '.' || part === '..')
  ) {
    throw contractError(
      'HTTP_RECON_URL_AMBIGUOUS',
      `${label} contains an ambiguous path encoding`,
    )
  }
}

function parseExactHttpsUrl(value, label, {
  originOnly = false,
  allowPrivateTargets = false,
  allowInsecureHttp = false,
  allowQuery = false,
} = {}) {
  let url
  try {
    url = new URL(value)
  } catch (error) {
    throw contractError(
      'HTTP_RECON_URL_INVALID',
      `${label} is not a valid URL`,
      [],
      { cause: error },
    )
  }
  const bareHostname = url.hostname.startsWith('[') && url.hostname.endsWith(']')
    ? url.hostname.slice(1, -1)
    : url.hostname
  const allowedProtocols = allowInsecureHttp ? ['https:', 'http:'] : ['https:']
  if (
    !allowedProtocols.includes(url.protocol)
    || url.username !== ''
    || url.password !== ''
    || url.hash !== ''
    || ((!allowQuery || originOnly) && url.search !== '')
    || (!allowPrivateTargets && isIP(bareHostname) !== 0)
    || bareHostname.endsWith('.')
    || bareHostname.includes('*')
  ) {
    throw contractError(
      'HTTP_RECON_URL_SCOPE_INVALID',
      `${label} must be one credential-free URL within the attested protocol, host, and query scope`,
    )
  }
  if (originOnly) {
    if (value !== url.origin || url.pathname !== '/') {
      throw contractError(
        'HTTP_RECON_ORIGIN_NOT_CANONICAL',
        `${label} must be an exact canonical origin without a trailing slash`,
      )
    }
  } else if (value !== url.href) {
    throw contractError(
      'HTTP_RECON_URL_NOT_CANONICAL',
      `${label} must equal its canonical URL serialization`,
    )
  }
  assertNoAmbiguousPath(url, label)
  return url
}

export function controllerPolicyHttpReconTargetId(canonicalTarget) {
  return `target:sha256:${sha256Hex(canonicalJson({
    family: 'https',
    canonical_locator: canonicalTarget,
  }))}`
}

function hasExactKeys(value, keys) {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && Object.keys(value).toSorted().join(',') === [...keys].toSorted().join(',')
}

function controllerPolicyBindingsMatch(left, right) {
  return left?.mode === 'CONTROLLER_DEPLOYMENT_POLICY'
    && right?.mode === 'CONTROLLER_DEPLOYMENT_POLICY'
    && left.policy_id === right.policy_id
    && left.policy_sha256 === right.policy_sha256
    && left.target_id === right.target_id
    && left.effect === right.effect
    && left.admitted_at === right.admitted_at
    && left.revocation_check_id === right.revocation_check_id
}

export function assertValidControllerPolicyHttpReconAuthority(
  value,
  { now, requireCurrentValidity = true } = {},
) {
  assertSchema(
    validateControllerPolicyAuthoritySchema,
    value,
    'controller deployment-policy HTTP-recon authority',
  )
  const admittedAt = parseExactTimestamp(
    value.admitted_at,
    'controller policy admitted_at',
  )
  if (requireCurrentValidity) {
    const current = now instanceof Date ? now.getTime() : new Date(now).getTime()
    if (!Number.isFinite(current)) {
      throw contractError('HTTP_RECON_TIME_INVALID', 'verification time is invalid')
    }
    if (current < admittedAt) {
      throw contractError(
        'HTTP_RECON_AUTHORIZATION_NOT_YET_VALID',
        `controller policy admission is not valid before ${value.admitted_at}`,
      )
    }
    if (current >= admittedAt + CONTROLLER_DEPLOYMENT_POLICY_LIMITS.max_wall_time_ms) {
      throw contractError(
        'HTTP_RECON_AUTHORIZATION_EXPIRED',
        'controller policy admission has exceeded the fixed 15-minute execution window',
      )
    }
  }
  return value
}

export function createControllerPolicyHttpReconAuthority({
  controllerPolicyAuthority,
}) {
  if (!hasExactKeys(controllerPolicyAuthority, CONTROLLER_POLICY_ADMISSION_FIELDS)) {
    throw contractError(
      'HTTP_RECON_CONTROLLER_POLICY_AUTHORITY_INVALID',
      'controller policy admission must contain exactly policy_id, policy_sha256, target_id, effect, admitted_at, and revocation_check_id',
    )
  }
  return assertValidControllerPolicyHttpReconAuthority({
    mode: 'CONTROLLER_DEPLOYMENT_POLICY',
    ...structuredClone(controllerPolicyAuthority),
  }, {
    now: new Date(controllerPolicyAuthority.admitted_at),
  })
}

export function assertValidControllerPolicyHttpReconReceipt(
  value,
  { now, requireCurrentValidity = true } = {},
) {
  assertSchema(
    validateControllerPolicyReceiptSchema,
    value,
    'controller deployment-policy HTTP-recon receipt',
  )
  const target = parseExactHttpsUrl(
    value.canonical_target,
    'controller policy canonical_target',
  )
  assertValidControllerPolicyHttpReconAuthority(value.authority, {
    now,
    requireCurrentValidity,
  })
  if (value.authority.target_id !== controllerPolicyHttpReconTargetId(target.href)) {
    throw contractError(
      'HTTP_RECON_CONTROLLER_POLICY_TARGET_MISMATCH',
      'controller policy target_id does not bind the canonical target',
    )
  }
  if (
    canonicalJson(value.limits)
      !== canonicalJson(CONTROLLER_DEPLOYMENT_POLICY_LIMITS)
  ) {
    throw contractError(
      'HTTP_RECON_CONTROLLER_POLICY_LIMITS_INVALID',
      'controller policy receipt must bind the exact one-request HTTP-recon limits',
    )
  }
  return value
}

export function createControllerPolicyHttpReconReceipt({
  authority,
  targetUrl,
  planSha256,
}) {
  const target = parseExactHttpsUrl(targetUrl, 'targetUrl')
  return assertValidControllerPolicyHttpReconReceipt({
    authority: structuredClone(authority),
    canonical_target: target.href,
    limits: structuredClone(CONTROLLER_DEPLOYMENT_POLICY_LIMITS),
    plan_sha256: planSha256,
  }, {
    now: new Date(authority.admitted_at),
  })
}

export function buildControllerPolicyHttpReconPlan({
  engagementId,
  authority,
  targetUrl,
  tlsSpkiSha256,
}) {
  assertValidControllerPolicyHttpReconAuthority(authority, {
    requireCurrentValidity: false,
  })
  const target = parseExactHttpsUrl(targetUrl, 'targetUrl')
  if (authority.target_id !== controllerPolicyHttpReconTargetId(target.href)) {
    throw contractError(
      'HTTP_RECON_CONTROLLER_POLICY_TARGET_MISMATCH',
      'controller policy target_id does not bind targetUrl',
    )
  }
  const projection = {
    sequence: 1,
    method: 'HEAD',
    url: target.href,
    safe_to_get: false,
  }
  const actions = [{
    action_id: `http-recon-action:${sha256Hex(canonicalJson(projection))}`,
    ...projection,
  }]
  const plan = {
    schema_version: '1.0.0',
    kind: 'red-team-audit/http-recon-plan',
    authorization_mode: 'CONTROLLER_DEPLOYMENT_POLICY',
    engagement_id: engagementId,
    authorization: structuredClone(authority),
    target: {
      origin: target.origin,
      tls: tlsSpkiSha256 === undefined
        ? { mode: 'PKIX_HOSTNAME' }
        : {
            mode: 'PKIX_HOSTNAME_AND_SPKI_PIN',
            spki_sha256: tlsSpkiSha256,
          },
    },
    limits: structuredClone(CONTROLLER_DEPLOYMENT_POLICY_LIMITS),
    actions,
  }
  return {
    plan,
    actions,
    plan_sha256: sha256Hex(canonicalJson(plan)),
  }
}

function assertAttestedScopeSemantics(
  scope,
  { now, requireCurrentValidity = true } = {},
) {
  const opts = scope.schema_version === '1.4.0' ? (scope.recon_options ?? {}) : {}
  const allowPrivateTargets = opts.allow_private_targets === true
  const allowInsecureHttp = opts.allow_insecure_http === true
  const allowQuery = opts.allow_query === true
  const targetOrigin = parseExactHttpsUrl(
    scope.target.origin,
    'target.origin',
    {
      originOnly: true,
      allowPrivateTargets,
      allowInsecureHttp,
    },
  )
  if (targetOrigin.protocol === 'http:') {
    if (!allowInsecureHttp || scope.target.tls?.mode !== 'INSECURE_HTTP_OPT_IN') {
      throw contractError(
        'HTTP_RECON_ATTESTED_MODE_INVALID',
        'plaintext HTTP targets require --allow-insecure-http and INSECURE_HTTP_OPT_IN TLS mode',
      )
    }
  } else if (scope.target.tls?.mode === 'INSECURE_HTTP_OPT_IN') {
    throw contractError(
      'HTTP_RECON_ATTESTED_MODE_INVALID',
      'HTTPS targets must use a PKIX TLS verification policy',
    )
  }
  if (
    scope.requests.length > scope.limits.max_probe_requests
    || (scope.schema_version !== '1.4.0' && (
      scope.requests.length !== 1 || scope.limits.max_probe_requests !== 1
    ))
  ) {
    throw contractError(
      'HTTP_RECON_LIMITS_INVALID',
      'attested request count exceeds max_probe_requests limits',
    )
  }
  for (const [index, req] of scope.requests.entries()) {
    const requestUrl = parseExactHttpsUrl(req.url, `requests[${index}].url`, {
      allowPrivateTargets,
      allowInsecureHttp,
      allowQuery,
    })
    if (req.request_headers !== undefined) {
      if (
        scope.schema_version !== '1.4.0'
        && Object.hasOwn(req.request_headers, 'custom_headers')
      ) {
        throw contractError(
          'HTTP_RECON_HEADER_DESCRIPTOR_INVALID',
          'custom request headers require schema_version 1.4.0',
        )
      }
      try {
        resolveHttpReconRequestHeaders({
          descriptor: req.request_headers,
          method: req.method,
        })
      } catch (cause) {
        throw contractError(
          'HTTP_RECON_HEADER_DESCRIPTOR_INVALID',
          'operator-attested diagnostic request-header descriptor is invalid',
          [],
          { cause },
        )
      }
    }
    if (requestUrl.origin !== targetOrigin.origin) {
      throw contractError(
        'HTTP_RECON_ACTION_ORIGIN_MISMATCH',
        'the attested action must use the exact attested target origin',
      )
    }
  }
  const notBefore = parseExactTimestamp(
    scope.validity.not_before,
    'validity.not_before',
  )
  const notAfter = parseExactTimestamp(
    scope.validity.not_after,
    'validity.not_after',
  )
  const attestedAt = parseExactTimestamp(
    scope.authorization.attested_at,
    'authorization.attested_at',
  )
  if (
    attestedAt !== notBefore
    || notBefore >= notAfter
    || notAfter - notBefore !== OPERATOR_ATTESTED_LIMITS.max_wall_time_ms
  ) {
    throw contractError(
      'HTTP_RECON_VALIDITY_WINDOW_INVALID',
      'operator-attested validity must begin at attestation and use the fixed 15-minute window',
    )
  }
  if (requireCurrentValidity) {
    const current = now instanceof Date ? now.getTime() : new Date(now).getTime()
    if (!Number.isFinite(current)) {
      throw contractError('HTTP_RECON_TIME_INVALID', 'verification time is invalid')
    }
    if (current < notBefore) {
      throw contractError(
        'HTTP_RECON_AUTHORIZATION_NOT_YET_VALID',
        `operator attestation is not valid before ${scope.validity.not_before}`,
      )
    }
    if (current >= notAfter) {
      throw contractError(
        'HTTP_RECON_AUTHORIZATION_EXPIRED',
        `operator attestation expired at ${scope.validity.not_after}`,
      )
    }
  }
  return scope
}

export function validateOperatorAttestedHttpReconScope(value) {
  const valid = validateAttestedScopeSchema(value)
  return {
    valid,
    errors: valid ? [] : normalizeAjvErrors(validateAttestedScopeSchema.errors),
  }
}

export function assertValidOperatorAttestedHttpReconScope(value, options = {}) {
  assertSchema(
    validateAttestedScopeSchema,
    value,
    'operator-attested HTTP-recon scope',
  )
  return assertAttestedScopeSemantics(value, options)
}

export function createOperatorAttestedHttpReconScope({
  engagementId,
  authorizationId,
  targetUrl,
  targetUrls,
  tlsSpkiSha256,
  method = 'HEAD',
  safeToGet,
  requestHeaderProfile,
  customHeaders,
  allowPrivateTargets = false,
  allowInsecureHttp = false,
  allowQuery = false,
  retainBody = false,
  maxActions,
  operatorId,
  authorizedBy,
  authorizationReference,
  environment = 'production',
  now = new Date(),
}) {
  const normalizedMethod = typeof method === 'string' ? method.toUpperCase() : method
  const effectiveSafeToGet = safeToGet === undefined
    ? normalizedMethod === 'GET'
    : safeToGet
  if (
    (normalizedMethod === 'GET' && effectiveSafeToGet !== true)
    || (normalizedMethod !== 'GET' && effectiveSafeToGet === true)
  ) {
    throw contractError(
      'HTTP_RECON_GET_ACKNOWLEDGMENT_INVALID',
      'safe-to-get acknowledgment is required only for an attested GET action',
    )
  }
  const rawUrls = Array.isArray(targetUrls) && targetUrls.length > 0
    ? targetUrls
    : [targetUrl]
  const parsedTargets = rawUrls.map((item, idx) => parseExactHttpsUrl(
    item,
    idx === 0 ? 'targetUrl' : `targetUrls[${idx}]`,
    {
      allowPrivateTargets: allowPrivateTargets === true,
      allowInsecureHttp: allowInsecureHttp === true,
      allowQuery: allowQuery === true,
    },
  ))
  const parsedTarget = parsedTargets[0]
  const effectiveMaxActions = maxActions === undefined ? parsedTargets.length : maxActions
  if (
    !Number.isSafeInteger(effectiveMaxActions)
    || effectiveMaxActions < 1
    || effectiveMaxActions > 256
    || parsedTargets.length > effectiveMaxActions
  ) {
    throw contractError(
      'HTTP_RECON_MAX_ACTIONS_INVALID',
      'maxActions must be an integer in 1..256 at least equal to the planned URL count',
    )
  }
  const hasCustomHeaders = customHeaders !== undefined && customHeaders !== null && (
    Array.isArray(customHeaders)
      ? customHeaders.length > 0
      : Object.keys(customHeaders).length > 0
  )
  const useExtendedSchema = hasCustomHeaders
    || allowPrivateTargets === true
    || allowInsecureHttp === true
    || allowQuery === true
    || retainBody === true
    || effectiveMaxActions > 1
    || parsedTargets.length > 1
  const headerDescriptor = requestHeaderProfile === undefined && !hasCustomHeaders
    ? undefined
    : createHttpReconRequestHeaderDescriptor({
        profile: requestHeaderProfile,
        customHeaders: hasCustomHeaders ? customHeaders : undefined,
        method: normalizedMethod,
      })
  const attestedAt = new Date(now).toISOString()
  const requests = parsedTargets.map((target) => ({
    method: normalizedMethod,
    url: target.href,
    ...(headerDescriptor === undefined
      ? {}
      : { request_headers: structuredClone(headerDescriptor) }),
    ...(normalizedMethod === 'GET' ? { safe_to_get: true } : {}),
  }))
  const tls = parsedTarget.protocol === 'http:'
    ? { mode: 'INSECURE_HTTP_OPT_IN' }
    : (tlsSpkiSha256 === undefined
        ? { mode: 'PKIX_HOSTNAME' }
        : {
            mode: 'PKIX_HOSTNAME_AND_SPKI_PIN',
            spki_sha256: tlsSpkiSha256,
          })
  const limits = {
    ...structuredClone(OPERATOR_ATTESTED_LIMITS),
    max_probe_requests: effectiveMaxActions,
    max_aggregate_response_bytes: OPERATOR_ATTESTED_LIMITS.max_response_bytes * effectiveMaxActions,
  }
  const reconOptions = {
    ...(allowPrivateTargets === true ? { allow_private_targets: true } : {}),
    ...(allowInsecureHttp === true ? { allow_insecure_http: true } : {}),
    ...(allowQuery === true ? { allow_query: true } : {}),
    ...(retainBody === true ? { retain_body: true } : {}),
  }
  const scope = {
    schema_version: useExtendedSchema
      ? '1.4.0'
      : (requestHeaderProfile === undefined ? '1.0.0' : '1.1.0'),
    kind: 'red-team-audit/http-recon-attested-scope',
    engagement_id: engagementId,
    environment,
    authorization: {
      mode: 'OPERATOR_ATTESTED',
      authorization_id: authorizationId,
      statement: OPERATOR_ATTESTED_AUTHORIZATION_STATEMENT,
      operator_id: operatorId,
      authorized_by: authorizedBy,
      authorization_reference: authorizationReference,
      attested_at: attestedAt,
      independently_verified: false,
    },
    target: {
      origin: parsedTarget.origin,
      tls,
    },
    ...(useExtendedSchema && Object.keys(reconOptions).length > 0
      ? { recon_options: reconOptions }
      : {}),
    validity: {
      not_before: attestedAt,
      not_after: new Date(
        Date.parse(attestedAt) + OPERATOR_ATTESTED_LIMITS.max_wall_time_ms,
      ).toISOString(),
    },
    limits,
    stop_conditions: [
      'AUTHORIZATION_WITHDRAWN',
      'EMERGENCY_STOP_REQUESTED',
      'AUTHORIZATION_WINDOW_CLOSED',
      'TARGET_IDENTITY_CHANGED',
      'LIMIT_REACHED',
      'UNEXPECTED_SIDE_EFFECT',
    ],
    requests,
  }
  return assertValidOperatorAttestedHttpReconScope(scope, {
    now: new Date(attestedAt),
  })
}

export function buildOperatorAttestedHttpReconPlan(scope) {
  assertValidOperatorAttestedHttpReconScope(scope, {
    requireCurrentValidity: false,
  })
  const actions = scope.requests.map((request, index) => {
    const projection = {
      sequence: index + 1,
      method: request.method,
      url: request.url,
      ...(request.request_headers === undefined
        ? {}
        : { request_headers: structuredClone(request.request_headers) }),
      safe_to_get: request.method === 'GET',
    }
    return {
      action_id: `http-recon-action:${sha256Hex(canonicalJson(projection))}`,
      ...projection,
    }
  })
  const plan = {
    schema_version: scope.schema_version,
    kind: 'red-team-audit/http-recon-plan',
    authorization_mode: 'OPERATOR_ATTESTED',
    engagement_id: scope.engagement_id,
    authorization: structuredClone(scope.authorization),
    target: structuredClone(scope.target),
    ...(scope.recon_options === undefined
      ? {}
      : { recon_options: structuredClone(scope.recon_options) }),
    validity: structuredClone(scope.validity),
    limits: structuredClone(scope.limits),
    actions,
  }
  return {
    plan,
    actions,
    plan_sha256: sha256Hex(canonicalJson(plan)),
    scope_sha256: sha256Hex(canonicalJson(scope)),
  }
}

export function validateHttpReconRun(value) {
  const valid = validateRunSchema(value)
  return { valid, errors: valid ? [] : normalizeAjvErrors(validateRunSchema.errors) }
}

function assertActionState(action) {
  const hasLease = action.leased_at !== null
  const hasSent = action.sent_at !== null
  const hasCompleted = action.completed_at !== null
  const hasObservation = action.observation_path !== null
    && action.observation_sha256 !== null
  const hasError = action.error !== null
  const valid = {
    PENDING: action.attempt_count === 0
      && !hasLease && !hasSent && !hasCompleted && !hasObservation && !hasError,
    LEASED: action.attempt_count === 1
      && hasLease && !hasSent && !hasCompleted && !hasObservation && !hasError,
    PAUSED_BEFORE_SEND: action.attempt_count === 1
      && hasLease && !hasSent && !hasCompleted && !hasObservation && !hasError,
    SENT: action.attempt_count === 1
      && hasLease && hasSent && !hasCompleted && !hasObservation && !hasError,
    COMMITTED: action.attempt_count === 1
      && hasLease && hasSent && hasCompleted && hasObservation && !hasError,
    FAILED: action.attempt_count === 1
      && hasLease && hasCompleted && !hasObservation && hasError,
    DELIVERY_AMBIGUOUS: action.attempt_count === 1
      && hasLease && hasSent && hasCompleted && !hasObservation && hasError,
  }[action.state]
  if (!valid) {
    throw contractError(
      'HTTP_RECON_ACTION_STATE_INVALID',
      `action ${action.action_id} fields do not match state ${action.state}`,
    )
  }
}

export function assertValidHttpReconRun(value) {
  assertSchema(validateRunSchema, value, 'authorized HTTP-recon run')
  const isExtendedAttested = value.authorization.mode === 'OPERATOR_ATTESTED'
    && value.schema_version === '1.4.0'
  const allowedTlsModes = isExtendedAttested && value.recon_options?.allow_insecure_http === true
    ? ['PKIX_HOSTNAME', 'PKIX_HOSTNAME_AND_SPKI_PIN', 'INSECURE_HTTP_OPT_IN']
    : ['PKIX_HOSTNAME', 'PKIX_HOSTNAME_AND_SPKI_PIN']
  if (
    (!isExtendedAttested && (
      value.actions.length !== 1 || value.limits.max_probe_requests !== 1
    ))
    || (isExtendedAttested && (
      value.actions.length < 1
      || value.actions.length > value.limits.max_probe_requests
      || value.limits.max_probe_requests > 256
    ))
    || value.limits.max_target_proof_requests !== 0
    || value.limits.max_target_proof_response_bytes !== 0
    || value.budget.proof_requests_used !== 0
    || !allowedTlsModes.includes(value.target.tls?.mode)
  ) {
    throw contractError(
      'HTTP_RECON_ATTESTED_MODE_INVALID',
      'HTTP reconnaissance requires valid action limits, an explicit PKIX TLS policy, and zero proof budget',
    )
  }
  if (value.authorization.mode === 'OPERATOR_ATTESTED') {
    if (value.authorization.attested_at !== value.authorization.valid_from) {
      throw contractError(
        'HTTP_RECON_ATTESTED_MODE_INVALID',
        'operator-attested run validity must begin at attestation',
      )
    }
  } else if (value.authorization.mode === 'CONTROLLER_DEPLOYMENT_POLICY') {
    assertValidControllerPolicyHttpReconAuthority(value.authorization, {
      requireCurrentValidity: false,
    })
    if (
      value.authorization.target_id
        !== controllerPolicyHttpReconTargetId(value.actions[0].url)
      || new URL(value.actions[0].url).origin !== value.target.origin
      || canonicalJson(CONTROLLER_DEPLOYMENT_POLICY_LIMITS)
        !== canonicalJson(value.limits)
      || value.actions[0].method !== 'HEAD'
      || value.actions[0].safe_to_get !== false
      || value.actions[0].request_headers !== undefined
      || Date.parse(value.created_at) < Date.parse(value.authorization.admitted_at)
      || Date.parse(value.created_at) >= Date.parse(value.authorization.admitted_at)
        + CONTROLLER_DEPLOYMENT_POLICY_LIMITS.max_wall_time_ms
    ) {
      throw contractError(
        'HTTP_RECON_CONTROLLER_POLICY_MODE_INVALID',
        'controller policy run must preserve its admitted target, exact one-request limits, HEAD-only action, and admission window',
      )
    }
  }
  if (Date.parse(value.updated_at) < Date.parse(value.created_at)) {
    throw contractError(
      'HTTP_RECON_RUN_TIME_INVALID',
      'run updated_at cannot precede created_at',
    )
  }
  const actionIds = new Set()
  for (const [index, action] of value.actions.entries()) {
    if (action.sequence !== index + 1 || actionIds.has(action.action_id)) {
      throw contractError(
      'HTTP_RECON_ACTION_ORDER_INVALID',
      'run actions must have unique IDs in contiguous sealed sequence order',
      )
    }
    actionIds.add(action.action_id)
    assertActionState(action)
  }
  if (
    value.budget.proof_requests_used > value.limits.max_target_proof_requests
    || value.budget.probe_requests_used > value.limits.max_probe_requests
    || value.budget.response_bytes_used > value.limits.max_aggregate_response_bytes
  ) {
    throw contractError(
      'HTTP_RECON_BUDGET_INVALID',
      'run budget exceeds the sealed hard limits',
    )
  }
  if (
    value.state === 'PLANNED'
    && value.actions.some(({ state }) => state !== 'PENDING')
  ) {
    throw contractError(
      'HTTP_RECON_RUN_STATE_INVALID',
      'PLANNED run cannot contain attempted actions',
    )
  }
  if (
    value.actions.some(({ state }) => state === 'PAUSED_BEFORE_SEND')
    && (value.state !== 'ACTIVE' || !['1.3.0', '1.4.0'].includes(value.schema_version))
  ) {
    throw contractError(
      'HTTP_RECON_RUN_STATE_INVALID',
      'a safely paused before-send action requires an ACTIVE resumable schema-1.3 run',
    )
  }
  if (
    value.state === 'PROBE_PLAN_COMPLETE'
    && value.actions.some(({ state }) => state !== 'COMMITTED')
  ) {
    throw contractError(
      'HTTP_RECON_RUN_STATE_INVALID',
      'PROBE_PLAN_COMPLETE requires every sealed action to be committed',
    )
  }
  if (value.state === 'STOPPED' && value.stop === null) {
    throw contractError(
      'HTTP_RECON_RUN_STATE_INVALID',
      'STOPPED run requires stop evidence',
    )
  }
  if (
    value.stop !== null
    && (
      value.authorization.mode === 'CONTROLLER_DEPLOYMENT_POLICY'
        ? value.stop.controller_policy_authority === undefined
          || !controllerPolicyBindingsMatch(
            value.stop.controller_policy_authority,
            value.authorization,
          )
        : typeof value.stop.operator_id !== 'string'
    )
  ) {
    throw contractError(
      'HTTP_RECON_STOP_AUTHORITY_INVALID',
      'run stop evidence must preserve the authorization-mode identity',
    )
  }
  if (
    value.state === 'OUTCOME_UNCERTAIN'
    && !value.actions.some(({ state }) => state === 'DELIVERY_AMBIGUOUS')
  ) {
    throw contractError(
      'HTTP_RECON_RUN_STATE_INVALID',
      'OUTCOME_UNCERTAIN requires a delivery-ambiguous action',
    )
  }
  return value
}

export function validateHttpReconObservation(value) {
  const valid = validateObservationSchema(value)
  return {
    valid,
    errors: valid ? [] : normalizeAjvErrors(validateObservationSchema.errors),
  }
}

export function assertValidHttpReconObservation(value) {
  assertSchema(
    validateObservationSchema,
    value,
    'authorized HTTP-recon observation',
  )
  const isExtended = value.schema_version === '1.4.0'
  parseExactHttpsUrl(value.url, 'observation.url', {
    allowPrivateTargets: isExtended,
    allowInsecureHttp: isExtended && value.network?.tls_verification === 'INSECURE_HTTP_OPT_IN',
    allowQuery: isExtended,
  })
  if (!isExtended && (
    value.body.retained !== false
    || value.body.bytes !== null
    || value.body.retained_size !== 0
    || Object.hasOwn(value.body, 'retained_body_path')
    || value.network.tls_verification === 'INSECURE_HTTP_OPT_IN'
  )) {
    throw contractError(
      'HTTP_RECON_OBSERVATION_BODY_INVALID',
      'schema 1.0.0 observation cannot retain response body bytes or omit TLS verification',
    )
  }
  if (value.authority.mode === 'CONTROLLER_DEPLOYMENT_POLICY') {
    assertValidControllerPolicyHttpReconAuthority(value.authority, {
      requireCurrentValidity: false,
    })
    if (
      value.authority.target_id !== controllerPolicyHttpReconTargetId(value.url)
      || value.method !== 'HEAD'
    ) {
      throw contractError(
        'HTTP_RECON_CONTROLLER_POLICY_OBSERVATION_INVALID',
        'controller policy observation must preserve its exact admitted HEAD target',
      )
    }
  }
  if (
    value.body.truncated
    && value.body.digest_scope !== 'captured-prefix'
  ) {
    throw contractError(
      'HTTP_RECON_OBSERVATION_BODY_INVALID',
      'truncated observation body must use captured-prefix digest scope',
    )
  }
  return value
}
