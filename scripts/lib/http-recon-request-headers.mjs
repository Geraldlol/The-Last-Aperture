import { createHash } from 'node:crypto'
import { compareCanonicalStrings } from './canonical-order.mjs'

const PROFILE_DEFINITIONS = Object.freeze({
  'cors-hostile-origin-get-v1': Object.freeze({
    method: 'GET',
    headers: Object.freeze({ origin: 'https://red-team-audit.invalid' }),
  }),
  'x-forwarded-for-loopback-v1': Object.freeze({
    method: 'GET',
    headers: Object.freeze({ 'x-forwarded-for': '127.0.0.1' }),
  }),
  'x-real-ip-loopback-v1': Object.freeze({
    method: 'GET',
    headers: Object.freeze({ 'x-real-ip': '127.0.0.1' }),
  }),
  'forwarded-loopback-https-v1': Object.freeze({
    method: 'GET',
    headers: Object.freeze({ forwarded: 'for=127.0.0.1;proto=https' }),
  }),
  'x-http-method-override-get-v1': Object.freeze({
    method: 'OPTIONS',
    headers: Object.freeze({ 'x-http-method-override': 'GET' }),
  }),
})

export const HTTP_RECON_REQUEST_HEADER_PROFILES = Object.freeze(
  Object.keys(PROFILE_DEFINITIONS).sort(compareCanonicalStrings),
)

const HEADER_NAME_PATTERN = /^[!#$%&'*+.^_`|~0-9a-z-]{1,128}$/
const FORBIDDEN_CUSTOM_HEADERS = new Set([
  '__proto__',
  'connection',
  'constructor',
  'content-length',
  'expect',
  'host',
  'keep-alive',
  'prototype',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function profileError(code, message) {
  const error = new Error(message)
  error.name = 'HttpReconRequestHeaderProfileError'
  error.code = code
  return error
}

function exactObject(value, label) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw profileError('HTTP_RECON_HEADER_PROFILE_INVALID', `${label} must be an object`)
  }
  return value
}

export function parseHttpReconHeaderInput(raw) {
  if (typeof raw !== 'string' || /[\r\n\0]/.test(raw)) {
    throw profileError(
      'HTTP_RECON_HEADER_INVALID',
      'custom request header must be a single Name: Value line without control characters',
    )
  }
  const colon = raw.indexOf(':')
  if (colon <= 0) {
    throw profileError(
      'HTTP_RECON_HEADER_INVALID',
      'custom request header must use Name: Value syntax',
    )
  }
  const rawName = raw.slice(0, colon)
  if (/\s/.test(rawName)) {
    throw profileError(
      'HTTP_RECON_HEADER_FORBIDDEN',
      'custom request header name must not contain whitespace (HTTP smuggling protection)',
    )
  }
  const name = rawName.toLowerCase()
  const value = raw.slice(colon + 1).trim()
  validateCustomHeaderField(name, value)
  return [name, value]
}

function validateCustomHeaderField(name, value) {
  if (typeof name !== 'string' || !HEADER_NAME_PATTERN.test(name)) {
    throw profileError('HTTP_RECON_HEADER_INVALID', `invalid HTTP header name: ${String(name)}`)
  }
  if (FORBIDDEN_CUSTOM_HEADERS.has(name) || name.startsWith('proxy-')) {
    throw profileError(
      'HTTP_RECON_HEADER_FORBIDDEN',
      `hop-by-hop or framing header is forbidden: ${name}`,
    )
  }
  if (
    typeof value !== 'string'
    || /[\u0000-\u001f\u007f]/.test(value)
    || Buffer.byteLength(value, 'utf8') > 4096
  ) {
    throw profileError(
      'HTTP_RECON_HEADER_INVALID',
      `custom header value for ${name} is invalid or exceeds 4096 bytes`,
    )
  }
}

function normalizeCustomHeaders(customHeaders) {
  if (customHeaders === undefined || customHeaders === null) return undefined
  const entries = Array.isArray(customHeaders)
    ? customHeaders.map((item) => (
        typeof item === 'string'
          ? parseHttpReconHeaderInput(item)
          : [String(item?.name ?? '').toLowerCase(), item?.value]
      ))
    : Object.entries(exactObject(customHeaders, 'custom_headers'))
  if (entries.length === 0) return undefined
  if (entries.length > 32) {
    throw profileError('HTTP_RECON_HEADER_INVALID', 'at most 32 custom headers are permitted')
  }
  const map = {}
  const seen = new Set()
  for (const [rawName, value] of entries) {
    const name = String(rawName).toLowerCase()
    if (name !== rawName && !Array.isArray(customHeaders)) {
      throw profileError('HTTP_RECON_HEADER_INVALID', 'custom_headers keys must be lowercase')
    }
    validateCustomHeaderField(name, value)
    if (seen.has(name)) {
      throw profileError('HTTP_RECON_HEADER_INVALID', `duplicate custom header: ${name}`)
    }
    seen.add(name)
    map[name] = value
  }
  return Object.fromEntries(
    Object.entries(map).sort(([left], [right]) => compareCanonicalStrings(left, right)),
  )
}

function definitionFor(profile, method) {
  const definition = PROFILE_DEFINITIONS[profile]
  if (definition === undefined) {
    throw profileError(
      'HTTP_RECON_HEADER_PROFILE_UNKNOWN',
      'diagnostic request-header profile is not controller-defined',
    )
  }
  if (method !== definition.method) {
    throw profileError(
      'HTTP_RECON_HEADER_PROFILE_METHOD_MISMATCH',
      `diagnostic request-header profile requires method ${definition.method}`,
    )
  }
  return definition
}

function headerSetSha256(headers) {
  const entries = Object.entries(headers)
    .sort(([left], [right]) => compareCanonicalStrings(left, right))
  return createHash('sha256')
    .update('red-team-audit/http-recon-diagnostic-request-headers/v1\0', 'utf8')
    .update(JSON.stringify(entries), 'utf8')
    .digest('hex')
}

export function createHttpReconRequestHeaderDescriptor({ profile, customHeaders, method }) {
  const normalizedCustom = normalizeCustomHeaders(customHeaders)
  if (normalizedCustom === undefined) {
    const definition = definitionFor(profile, method)
    return {
      profile,
      names: Object.keys(definition.headers).sort(compareCanonicalStrings),
      header_set_sha256: headerSetSha256(definition.headers),
    }
  }
  const baseHeaders = profile !== undefined && profile !== 'custom-headers-v1'
    ? definitionFor(profile, method).headers
    : {}
  const merged = { ...baseHeaders, ...normalizedCustom }
  return {
    profile: profile ?? 'custom-headers-v1',
    names: Object.keys(merged).sort(compareCanonicalStrings),
    header_set_sha256: headerSetSha256(merged),
    custom_headers: normalizedCustom,
  }
}

export function resolveHttpReconRequestHeaders({ descriptor, method }) {
  exactObject(descriptor, 'diagnostic request-header descriptor')
  const keys = Object.keys(descriptor).sort(compareCanonicalStrings)
  const hasCustom = Object.hasOwn(descriptor, 'custom_headers')
  const expectedKeys = hasCustom
    ? ['custom_headers', 'header_set_sha256', 'names', 'profile']
    : ['header_set_sha256', 'names', 'profile']
  if (JSON.stringify(keys) !== JSON.stringify(expectedKeys)) {
    throw profileError(
      'HTTP_RECON_HEADER_DESCRIPTOR_INVALID',
      'diagnostic request-header descriptor has unexpected fields',
    )
  }
  const expected = createHttpReconRequestHeaderDescriptor({
    profile: descriptor.profile,
    customHeaders: hasCustom ? descriptor.custom_headers : undefined,
    method,
  })
  if (
    descriptor.profile !== expected.profile
    || descriptor.header_set_sha256 !== expected.header_set_sha256
    || JSON.stringify(descriptor.names) !== JSON.stringify(expected.names)
  ) {
    throw profileError(
      'HTTP_RECON_HEADER_DESCRIPTOR_MISMATCH',
      'diagnostic request-header descriptor does not match its controller-owned profile',
    )
  }
  const baseHeaders = descriptor.profile !== 'custom-headers-v1'
    ? PROFILE_DEFINITIONS[descriptor.profile].headers
    : {}
  return hasCustom ? { ...baseHeaders, ...expected.custom_headers } : { ...baseHeaders }
}
