import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { normalizeCapturedRequest, redactRequest, requestSignature } from './bounty-authz-request.mjs'

const FLOWS_FILE = 'flows.jsonl'
const REQUESTS_FILE = 'authz-requests.json'
const FLOW_DB = 'flows.sqlite'

export const FLOW_KIND = 'red-team-audit/bounty-flow'

let sqliteDatabaseSyncPromise = null

async function loadDatabaseSync() {
  if (sqliteDatabaseSyncPromise === null) {
    sqliteDatabaseSyncPromise = import('node:sqlite').then((module) => module.DatabaseSync)
  }
  return sqliteDatabaseSyncPromise
}

// The proxy appends JSONL and only Node touches SQLite. That boundary is
// deliberate: no cross-language database locking, and the raw capture stays
// replayable if the schema changes.
export function parseFlowLines(text) {
  const flows = []
  const skipped = []
  for (const [index, line] of text.split('\n').entries()) {
    const trimmed = line.trim()
    if (trimmed.length === 0) continue
    let record
    try {
      record = JSON.parse(trimmed)
    } catch {
      skipped.push({ line: index + 1, reason: 'not-json' })
      continue
    }
    if (record?.kind !== FLOW_KIND) {
      skipped.push({ line: index + 1, reason: 'not-a-bounty-flow' })
      continue
    }
    if (typeof record.request?.url !== 'string' || typeof record.request?.method !== 'string') {
      skipped.push({ line: index + 1, reason: 'flow-missing-request' })
      continue
    }
    flows.push(record)
  }
  return { flows, skipped }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS flows (
  signature TEXT NOT NULL,
  observed_at TEXT,
  forwarded INTEGER NOT NULL,
  scope_decision TEXT NOT NULL,
  scope_reason TEXT,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  host TEXT,
  path TEXT,
  request_headers TEXT NOT NULL,
  request_body TEXT,
  status INTEGER,
  response_headers TEXT,
  response_body TEXT,
  PRIMARY KEY (signature, observed_at)
);
CREATE INDEX IF NOT EXISTS flows_host ON flows (host);
CREATE INDEX IF NOT EXISTS flows_status ON flows (status);
CREATE INDEX IF NOT EXISTS flows_decision ON flows (scope_decision);
`

function urlParts(url) {
  try {
    const parsed = new URL(url)
    return { host: parsed.hostname, path: parsed.pathname }
  } catch {
    return { host: null, path: null }
  }
}

const FILTERABLE_COLUMNS = new Map([
  ['host', 'string'],
  ['method', 'string'],
  ['status', 'integer'],
  ['scope_decision', 'string'],
  ['scope_reason', 'string'],
  ['forwarded', 'integer'],
  ['path', 'string'],
  ['url', 'string'],
])

const SIMPLE_EQUALITY_PREDICATE = /^([a-z_]+)\s*=\s*(?:'((?:[^'\\]|'')*)'|(-?\d+))$/i

function escapeLikePrefix(prefix) {
  return String(prefix).replace(/[\\%_]/g, '\\$&')
}

function buildParameterizedWhere({
  host,
  method,
  status,
  scopeDecision,
  forwarded,
  pathPrefix,
  filter,
  where,
}) {
  const clauses = []
  const bindings = []

  const structured = filter !== undefined && filter !== null
    ? filter
    : {}
  if (typeof structured !== 'object' || Array.isArray(structured)) {
    throw new Error('flow filter must be an options object')
  }

  const effectiveHost = host ?? structured.host
  const effectiveMethod = method ?? structured.method
  const effectiveStatus = status ?? structured.status
  const effectiveScopeDecision = scopeDecision ?? structured.scopeDecision ?? structured.scope_decision
  const effectiveForwarded = forwarded ?? structured.forwarded
  const effectivePathPrefix = pathPrefix ?? structured.pathPrefix ?? structured.path_prefix

  if (effectiveHost !== undefined) {
    if (typeof effectiveHost !== 'string' || effectiveHost.length === 0) {
      throw new Error('host filter must be a non-empty string')
    }
    clauses.push('host = ?')
    bindings.push(effectiveHost)
  }
  if (effectiveMethod !== undefined) {
    if (typeof effectiveMethod !== 'string' || effectiveMethod.length === 0) {
      throw new Error('method filter must be a non-empty string')
    }
    clauses.push('method = ?')
    bindings.push(effectiveMethod.toUpperCase())
  }
  if (effectiveStatus !== undefined) {
    const parsedStatus = typeof effectiveStatus === 'string' && /^\d+$/.test(effectiveStatus)
      ? Number.parseInt(effectiveStatus, 10)
      : effectiveStatus
    if (!Number.isSafeInteger(parsedStatus)) {
      throw new Error('status filter must be an integer')
    }
    clauses.push('status = ?')
    bindings.push(parsedStatus)
  }
  if (effectiveScopeDecision !== undefined) {
    if (typeof effectiveScopeDecision !== 'string' || effectiveScopeDecision.length === 0) {
      throw new Error('scopeDecision filter must be a non-empty string')
    }
    clauses.push('scope_decision = ?')
    bindings.push(effectiveScopeDecision)
  }
  if (effectiveForwarded !== undefined) {
    const forwardedInt = typeof effectiveForwarded === 'boolean'
      ? (effectiveForwarded ? 1 : 0)
      : effectiveForwarded
    if (forwardedInt !== 0 && forwardedInt !== 1) {
      throw new Error('forwarded filter must be a boolean or 0/1')
    }
    clauses.push('forwarded = ?')
    bindings.push(forwardedInt)
  }
  if (effectivePathPrefix !== undefined) {
    if (typeof effectivePathPrefix !== 'string' || effectivePathPrefix.length === 0) {
      throw new Error('pathPrefix filter must be a non-empty string')
    }
    clauses.push("path LIKE ? ESCAPE '\\'")
    bindings.push(`${escapeLikePrefix(effectivePathPrefix)}%`)
  }

  if (where !== undefined && where !== null) {
    if (typeof where !== 'string') {
      throw new Error('where filter must be a string predicate or omitted')
    }
    const trimmed = where.trim()
    if (trimmed.length > 0 && trimmed !== '1=1') {
      if (/;|--|\/\*|\b(?:union|select|insert|update|delete|drop|pragma|attach|or)\b/i.test(trimmed)) {
        throw new Error('unsafe SQL expression rejected in flow query filter')
      }
      const parts = trimmed.split(/\s+AND\s+/i)
      for (const part of parts) {
        const match = SIMPLE_EQUALITY_PREDICATE.exec(part.trim())
        if (match === null) {
          throw new Error(`unsupported or unsafe flow filter predicate: ${part.trim()}`)
        }
        const column = match[1].toLowerCase()
        const columnType = FILTERABLE_COLUMNS.get(column)
        if (columnType === undefined) {
          throw new Error(`unknown filterable flow column: ${column}`)
        }
        if (match[2] !== undefined) {
          if (columnType !== 'string') {
            throw new Error(`column ${column} requires an integer value`)
          }
          clauses.push(`${column} = ?`)
          bindings.push(match[2].replaceAll("''", "'"))
        } else {
          const intVal = Number.parseInt(match[3], 10)
          if (columnType !== 'integer' || !Number.isSafeInteger(intVal)) {
            throw new Error(`column ${column} does not accept integer predicate ${match[3]}`)
          }
          clauses.push(`${column} = ?`)
          bindings.push(intVal)
        }
      }
    }
  }

  return {
    whereSql: clauses.length === 0 ? '1 = 1' : clauses.join(' AND '),
    bindings,
  }
}

export async function openFlowStore(bundlePath) {
  const DatabaseSync = await loadDatabaseSync()
  const database = new DatabaseSync(join(bundlePath, FLOW_DB))
  database.exec(SCHEMA)
  return database
}

export async function ingestFlows({ bundlePath, flowsFile = FLOWS_FILE }) {
  let text = ''
  try {
    text = await readFile(join(bundlePath, flowsFile), 'utf8')
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { ingested: 0, skipped: [], blocked: 0, status: 'NO_CAPTURE_FILE' }
  }
  const { flows, skipped } = parseFlowLines(text)
  const database = await openFlowStore(bundlePath)
  const insert = database.prepare(`
    INSERT OR REPLACE INTO flows (
      signature, observed_at, forwarded, scope_decision, scope_reason,
      method, url, host, path, request_headers, request_body,
      status, response_headers, response_body
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)

  let blocked = 0
  try {
    for (const flow of flows) {
      if (flow.scope_decision !== 'ALLOW') blocked += 1
      const { host, path } = urlParts(flow.request.url)
      const signature = requestSignature(normalizeCapturedRequest({
        method: flow.request.method,
        url: flow.request.url,
        headers: flow.request.headers ?? {},
        body: flow.request.body ?? null,
      }))
      insert.run(
        signature,
        flow.observed_at ?? null,
        flow.forwarded === true ? 1 : 0,
        flow.scope_decision,
        flow.scope_reason ?? null,
        flow.request.method,
        flow.request.url,
        host,
        path,
        JSON.stringify(flow.request.headers ?? {}),
        flow.request.body ?? null,
        flow.response?.status ?? null,
        flow.response === null || flow.response === undefined ? null : JSON.stringify(flow.response.headers ?? {}),
        flow.response?.body ?? null,
      )
    }
  } finally {
    database.close()
  }

  return {
    ingested: flows.length,
    skipped,
    blocked,
    status: flows.length === 0 ? 'NO_FLOWS' : 'INGESTED',
  }
}

export async function queryFlows({
  bundlePath,
  host,
  method,
  status,
  scopeDecision,
  forwarded,
  pathPrefix,
  filter,
  where,
  limit = 100,
}) {
  const parsedLimit = typeof limit === 'string' && /^\d+$/.test(limit)
    ? Number.parseInt(limit, 10)
    : limit
  if (!Number.isSafeInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 10_000) {
    throw new Error('limit must be an integer between 1 and 10000')
  }
  const { whereSql, bindings } = buildParameterizedWhere({
    host,
    method,
    status,
    scopeDecision,
    forwarded,
    pathPrefix,
    filter,
    where,
  })
  const database = await openFlowStore(bundlePath)
  try {
    return database.prepare(
      `SELECT method, url, status, scope_decision, forwarded FROM flows WHERE ${whereSql} LIMIT ?`,
    ).all(...bindings, parsedLimit)
  } finally {
    database.close()
  }
}

// Turns captured traffic into the shape the authz grinder already consumes, so
// the proxy feeds P3 without either side knowing about the other.
export async function flowsToAuthzRequests({ bundlePath, ownerRole, flowsFile = FLOWS_FILE }) {
  let text = ''
  try {
    text = await readFile(join(bundlePath, flowsFile), 'utf8')
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return { imported: 0, status: 'NO_CAPTURE_FILE' }
  }
  const { flows } = parseFlowLines(text)
  const bySignature = new Map()
  for (const flow of flows) {
    // Only what actually reached the target. A blocked request is evidence about
    // the perimeter, not a request the grinder should replay.
    if (flow.forwarded !== true || flow.scope_decision !== 'ALLOW') continue
    const request = redactRequest(normalizeCapturedRequest({
      method: flow.request.method,
      url: flow.request.url,
      headers: flow.request.headers ?? {},
      body: flow.request.body ?? null,
      owner_role: ownerRole,
    }))
    bySignature.set(requestSignature(request), { ...request, request_id: `flow-${bySignature.size + 1}` })
  }
  const requests = [...bySignature.values()]
  await writeFile(
    join(bundlePath, REQUESTS_FILE),
    `${JSON.stringify({ schema_version: '1.0.0', requests }, null, 2)}\n`,
    'utf8',
  )
  return { imported: requests.length, status: requests.length === 0 ? 'NO_FORWARDED_FLOWS' : 'IMPORTED' }
}
