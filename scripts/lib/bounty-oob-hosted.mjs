import { isIP } from 'node:net'
import { buildRegisterBody, decryptInteraction, unwrapAesKey } from './bounty-oob-crypto.mjs'

export const HOSTED_SERVERS = Object.freeze([
  'oast.fun',
  'oast.pro',
  'oast.site',
  'oast.live',
  'oast.online',
  'oast.me',
])

const HOSTED_SERVER_SET = new Set(HOSTED_SERVERS)

export function normalizeCanonicalOobDomain(rawHost) {
  if (typeof rawHost !== 'string' || rawHost.length === 0 || rawHost.length > 253) {
    throw new Error('custom OOB server host must be a canonical DNS hostname')
  }
  const server = rawHost.toLowerCase()
  const labels = server.split('.')
  let parsed
  try {
    parsed = new URL(`http://${server}/`)
  } catch {
    throw new Error('custom OOB server host must be a canonical DNS hostname')
  }
  if (
    server !== rawHost.trim().toLowerCase()
    || isIP(server) !== 0
    || labels.length < 2
    || labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    || server === 'localhost'
    || server.endsWith('.localhost')
    || server.endsWith('.local')
    || parsed.username !== ''
    || parsed.password !== ''
    || parsed.port !== ''
    || parsed.hostname !== server
    || parsed.host !== server
  ) {
    throw new Error('custom OOB server host must be a canonical DNS hostname')
  }
  return server
}

export function assertHostedServerAllowed(server, { oobServerHost = null } = {}) {
  if (typeof server !== 'string' || server.length === 0) {
    throw new Error('hosted OOB server is not in the fixed hosted OOB server allowlist')
  }
  if (HOSTED_SERVER_SET.has(server)) return server
  if (oobServerHost !== null && oobServerHost !== undefined) {
    const customAllowed = normalizeCanonicalOobDomain(oobServerHost)
    if (server.toLowerCase() === customAllowed) return customAllowed
  }
  throw new Error('hosted OOB server is not in the fixed hosted OOB server allowlist')
}

const JSON_HEADERS = { 'Content-Type': 'application/json' }

async function requireOk(response, what) {
  if (response.ok) return response
  const body = await response.text().catch(() => '')
  throw new Error(`interactsh ${what} failed: HTTP ${response.status} ${body.slice(0, 200)}`)
}

export async function registerHostedSession({
  server,
  oobServerHost = null,
  correlationId,
  secret,
  publicKeyBase64,
  fetchImpl = fetch,
}) {
  const allowedServer = assertHostedServerAllowed(server, { oobServerHost })
  const response = await fetchImpl(`https://${allowedServer}/register`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: buildRegisterBody({ publicKeyBase64, secret, correlationId }),
    redirect: 'error',
  })
  await requireOk(response, 'register')
}

export async function pollHostedSession({
  server,
  oobServerHost = null,
  correlationId,
  secret,
  privateKey,
  fetchImpl = fetch,
}) {
  const allowedServer = assertHostedServerAllowed(server, { oobServerHost })
  const response = await fetchImpl(
    `https://${allowedServer}/poll?id=${encodeURIComponent(correlationId)}&secret=${encodeURIComponent(secret)}`,
    { redirect: 'error' },
  )
  await requireOk(response, 'poll')
  const body = await response.json()
  if (!Array.isArray(body.data) || body.data.length === 0) return []
  if (typeof body.aes_key !== 'string') {
    throw new Error('interactsh poll returned data without an aes key')
  }
  const aesKey = unwrapAesKey({ privateKey, aesKeyBase64: body.aes_key })
  return body.data.map((dataBase64) => decryptInteraction({ aesKey, dataBase64 }))
}

export async function deregisterHostedSession({
  server,
  oobServerHost = null,
  correlationId,
  secret,
  fetchImpl = fetch,
}) {
  const allowedServer = assertHostedServerAllowed(server, { oobServerHost })
  const response = await fetchImpl(`https://${allowedServer}/deregister`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ 'correlation-id': correlationId, 'secret-key': secret }),
    redirect: 'error',
  })
  await requireOk(response, 'deregister')
}
