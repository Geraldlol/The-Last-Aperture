import { isIP } from 'node:net'

export const MAX_CANDIDATE_LENGTH = 4096

const ALLOWED_SCHEMES = new Set(['http:', 'https:'])
const DEFAULT_PORTS = new Map([
  ['http:', 80],
  ['https:', 443],
])
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: false })

function refuse(reason) {
  return { ok: false, reason }
}

function isHexDigit(code) {
  return (code >= 0x30 && code <= 0x39)
    || (code >= 0x41 && code <= 0x46)
    || (code >= 0x61 && code <= 0x66)
}

function percentDecode(input) {
  if (!input.includes('%')) return input
  let output = ''
  let index = 0
  while (index < input.length) {
    if (
      input.charCodeAt(index) === 0x25
      && index + 2 < input.length
      && isHexDigit(input.charCodeAt(index + 1))
      && isHexDigit(input.charCodeAt(index + 2))
    ) {
      const bytes = []
      while (
        index + 2 < input.length
        && input.charCodeAt(index) === 0x25
        && isHexDigit(input.charCodeAt(index + 1))
        && isHexDigit(input.charCodeAt(index + 2))
      ) {
        bytes.push(Number.parseInt(input.slice(index + 1, index + 3), 16))
        index += 3
      }
      output += UTF8_DECODER.decode(Uint8Array.from(bytes))
      continue
    }
    output += input[index]
    index += 1
  }
  return output
}

function removeDotSegments(path) {
  const output = []
  const segments = path.split('/')
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index]
    if (segment === '.') {
      if (index === segments.length - 1) output.push('')
      continue
    }
    if (segment === '..') {
      if (output.length > 1) output.pop()
      if (index === segments.length - 1) output.push('')
      continue
    }
    output.push(segment)
  }
  let normalized = output.join('/')
  if (!normalized.startsWith('/')) {
    normalized = `/${normalized.replace(/^\/+/, '')}`
  }
  return normalized || '/'
}

function extractRawHttpPath(rawUrl) {
  const cleaned = rawUrl
    .replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '')
    .replace(/[\t\r\n]/g, '')
  const colonIndex = cleaned.indexOf(':')
  if (colonIndex === -1) return '/'
  const afterScheme = cleaned.slice(colonIndex + 1).replace(/^[\\/]+/, '')
  let pathStart = -1
  for (let index = 0; index < afterScheme.length; index += 1) {
    const ch = afterScheme[index]
    if (ch === '?' || ch === '#') return '/'
    if (ch === '/' || ch === '\\') {
      pathStart = index
      break
    }
  }
  if (pathStart === -1) return '/'
  let pathEnd = afterScheme.length
  for (let index = pathStart; index < afterScheme.length; index += 1) {
    const ch = afterScheme[index]
    if (ch === '?' || ch === '#') {
      pathEnd = index
      break
    }
  }
  return afterScheme.slice(pathStart, pathEnd).replaceAll('\\', '/')
}

function normalizeHost(hostname) {
  let host = hostname.toLowerCase()
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1)
  }
  if (host.endsWith('.')) {
    host = host.slice(0, -1)
    if (host.endsWith('.')) return null
  }
  if (host.length === 0) return null
  return host
}

export function canonicalizeCandidate(rawUrl) {
  try {
    if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
      return refuse('candidate-not-a-string')
    }
    if (rawUrl.length > MAX_CANDIDATE_LENGTH) {
      return refuse('candidate-too-long')
    }
    let parsed
    try {
      parsed = new URL(rawUrl)
    } catch {
      return refuse('candidate-unparsable')
    }
    if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
      return refuse('scheme-not-http')
    }
    if (parsed.username !== '' || parsed.password !== '') {
      return refuse('candidate-carries-userinfo')
    }
    const host = normalizeHost(parsed.hostname)
    if (host === null) {
      return refuse('host-not-canonicalizable')
    }
    const ipVersion = isIP(host)
    const hostKind = ipVersion === 4 ? 'ipv4' : ipVersion === 6 ? 'ipv6' : 'domain'
    const port = parsed.port === ''
      ? DEFAULT_PORTS.get(parsed.protocol)
      : Number.parseInt(parsed.port, 10)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return refuse('port-not-valid')
    }
    const rawPath = extractRawHttpPath(rawUrl)
    const path = removeDotSegments(percentDecode(rawPath) || '/')
    return { ok: true, target: { scheme: parsed.protocol, host, port, path, hostKind } }
  } catch {
    return refuse('candidate-canonicalization-failed')
  }
}
