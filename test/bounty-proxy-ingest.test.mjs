import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { isBuiltin } from 'node:module'
import { test } from 'node:test'

// Node 20 supports the manual/static controller, not this optional SQLite store.
// Keep every assertion active on the full-test Node 24 lane: a missing builtin
// or another import error there must still fail instead of becoming a skip.
const unsupportedSqliteRuntime = Number(process.versions.node.split('.')[0]) < 24 && !isBuiltin('node:sqlite')
const sqliteOptions = { skip: unsupportedSqliteRuntime ? 'Optional proxy store requires node:sqlite; covered in full on Node 24' : false }
const {
  FLOW_KIND,
  flowsToAuthzRequests,
  ingestFlows,
  parseFlowLines,
  queryFlows,
} = unsupportedSqliteRuntime ? {} : await import('../scripts/lib/bounty-proxy-ingest.mjs')

function flow(overrides = {}) {
  return {
    kind: FLOW_KIND,
    schema_version: '1.0.0',
    observed_at: '2026-08-21T12:00:00.000Z',
    forwarded: true,
    scope_decision: 'ALLOW',
    scope_reason: 'allow-rule-matched',
    scope_rule_id: 'a1',
    request: {
      method: 'GET',
      url: 'https://api.acme.example/api/orders/2',
      headers: { accept: 'application/json' },
      redacted_headers: ['authorization'],
      body: null,
      body_truncated: false,
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      redacted_headers: [],
      body: '{"id":"2"}',
      body_truncated: false,
    },
    ...overrides,
  }
}

const jsonl = (records) => `${records.map((r) => JSON.stringify(r)).join('\n')}\n`

async function bundleWith(records) {
  const dir = await mkdtemp(join(tmpdir(), 'bounty-proxy-'))
  await writeFile(join(dir, 'flows.jsonl'), jsonl(records), 'utf8')
  return dir
}

test('parses well formed flow lines and reports the rest', sqliteOptions, () => {
  const { flows, skipped } = parseFlowLines([
    JSON.stringify(flow()),
    'not json at all',
    JSON.stringify({ kind: 'something-else' }),
    JSON.stringify({ kind: FLOW_KIND, request: {} }),
    '',
  ].join('\n'))
  assert.equal(flows.length, 1)
  assert.deepEqual(skipped.map((s) => s.reason), ['not-json', 'not-a-bounty-flow', 'flow-missing-request'])
})

test('ingests flows into a queryable store', sqliteOptions, async () => {
  const dir = await bundleWith([
    flow(),
    flow({ request: { ...flow().request, url: 'https://api.acme.example/api/me' }, response: { ...flow().response, status: 403 } }),
  ])
  try {
    const result = await ingestFlows({ bundlePath: dir })
    assert.equal(result.ingested, 2)
    assert.equal(result.status, 'INGESTED')
    const all = await queryFlows({ bundlePath: dir })
    assert.equal(all.length, 2)
    const forbidden = await queryFlows({ bundlePath: dir, status: 403 })
    assert.equal(forbidden.length, 1)
    assert.match(forbidden[0].url, /\/api\/me$/)
    const byPrefix = await queryFlows({ bundlePath: dir, pathPrefix: '/api/orders' })
    assert.equal(byPrefix.length, 1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('the store is queryable by host and decision and rejects SQL injection filters', sqliteOptions, async () => {
  const dir = await bundleWith([
    flow(),
    flow({
      forwarded: false,
      scope_decision: 'DENY',
      scope_reason: 'candidate-unlisted',
      request: { ...flow().request, url: 'https://evil.example/x' },
      response: null,
    }),
  ])
  try {
    await ingestFlows({ bundlePath: dir })
    const denied = await queryFlows({ bundlePath: dir, where: "scope_decision = 'DENY'" })
    assert.equal(denied.length, 1)
    assert.equal(denied[0].forwarded, 0, 'a denied flow was never forwarded')
    const byHost = await queryFlows({ bundlePath: dir, host: 'api.acme.example' })
    assert.equal(byHost.length, 1)
    await assert.rejects(
      () => queryFlows({ bundlePath: dir, where: "1 UNION SELECT 'escape','x',200,'ALLOW',1" }),
      /unsafe|unsupported/i,
    )
    await assert.rejects(
      () => queryFlows({ bundlePath: dir, where: 'status = 403 OR 1=1' }),
      /unsafe|unsupported/i,
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('a missing capture file is reported, not thrown', sqliteOptions, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bounty-proxy-'))
  try {
    const result = await ingestFlows({ bundlePath: dir })
    assert.equal(result.status, 'NO_CAPTURE_FILE')
    assert.equal(result.ingested, 0)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('re-ingesting the same capture does not duplicate rows', sqliteOptions, async () => {
  const dir = await bundleWith([flow()])
  try {
    await ingestFlows({ bundlePath: dir })
    await ingestFlows({ bundlePath: dir })
    assert.equal((await queryFlows({ bundlePath: dir })).length, 1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('only forwarded in-scope flows become authz requests', sqliteOptions, async () => {
  const dir = await bundleWith([
    flow(),
    flow({ forwarded: false, scope_decision: 'DENY', request: { ...flow().request, url: 'https://evil.example/x' } }),
    flow({ forwarded: true, scope_decision: 'DENY', request: { ...flow().request, url: 'https://also-bad.example/x' } }),
  ])
  try {
    const result = await flowsToAuthzRequests({ bundlePath: dir, ownerRole: 'alice' })
    assert.equal(result.imported, 1, 'a blocked request is perimeter evidence, not something to replay')
    const stored = JSON.parse(await readFile(join(dir, 'authz-requests.json'), 'utf8'))
    assert.equal(stored.requests[0].owner_role, 'alice')
    assert.match(stored.requests[0].url, /api\.acme\.example/)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('captured requests are redacted on the way to the grinder', sqliteOptions, async () => {
  const dir = await bundleWith([flow({
    request: {
      ...flow().request,
      headers: { accept: 'application/json', authorization: 'Bearer leaked-value' },
    },
  })])
  try {
    await flowsToAuthzRequests({ bundlePath: dir, ownerRole: 'alice' })
    const raw = await readFile(join(dir, 'authz-requests.json'), 'utf8')
    assert.equal(raw.includes('leaked-value'), false)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('duplicate captured requests collapse by signature', sqliteOptions, async () => {
  const dir = await bundleWith([flow(), flow(), flow()])
  try {
    const result = await flowsToAuthzRequests({ bundlePath: dir, ownerRole: 'alice' })
    assert.equal(result.imported, 1, 'a browser polling the same endpoint is one request to replay')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
