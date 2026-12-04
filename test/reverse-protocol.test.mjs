import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import Ajv2020 from 'ajv/dist/2020.js'

import {
  assertValidNativeInteractionContract,
  buildNativeInteractionContract,
  canonicalNativeInteractionContract,
  digestNativeInteractionContract,
} from '../scripts/lib/reverse-protocol.mjs'
import { importWebHarEvidence } from '../scripts/lib/reverse-web-har.mjs'
import { stableJson } from '../scripts/lib/run-engine.mjs'

const HASH = 'b'.repeat(64)
const NATIVE_SCHEMA = JSON.parse(readFileSync(new URL('../schemas/native-interaction-contract.schema.json', import.meta.url), 'utf8'))
const validateNativeSchema = new Ajv2020({
  strict: true,
  strictTuples: false,
  allErrors: true,
  allowUnionTypes: true,
}).compile(NATIVE_SCHEMA)

function rebindContractId(contract) {
  const { contract_id: ignored, ...material } = contract
  contract.contract_id = `interaction:${createHash('sha256').update(stableJson(material, 0)).digest('hex').slice(0, 32)}`
}

function entry({ method, url, requestHeaders = [], requestCookies = [], postData, status = 200, responseHeaders = [], responseCookies = [], content }) {
  return {
    startedDateTime: '2026-09-11T12:00:00.000Z',
    time: 10,
    request: { method, url, headers: requestHeaders, cookies: requestCookies, ...(postData ? { postData } : {}) },
    response: {
      status,
      headers: responseHeaders,
      cookies: responseCookies,
      content: content ?? { mimeType: 'application/json', size: 10, text: '{}' },
    },
  }
}

function webEvidence() {
  const har = { log: { entries: [
    entry({
      method: 'POST',
      url: 'https://portal.example/auth/login',
      requestHeaders: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [
        { name: 'UserName', value: 'alice' },
        { name: 'Password', value: 'secret' },
      ] },
      status: 200,
      responseHeaders: [{ name: 'Set-Cookie', value: 'SessionCookie=secret' }],
      responseCookies: [{ name: 'SessionCookie', value: 'secret' }],
      content: { mimeType: 'application/json', size: 30, text: '{"status":"ok","nextUrl":"https://portal.example/home"}' },
    }),
    entry({
      method: 'POST',
      url: 'https://portal.example/session/start',
      requestHeaders: [{ name: 'Cookie', value: 'SessionCookie=secret' }],
      requestCookies: [{ name: 'SessionCookie', value: 'secret' }],
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'SessionId', value: 'secret' }] },
      status: 302,
      responseHeaders: [
        { name: 'Location', value: 'https://portal.example/api/clients/42' },
        { name: 'Set-Cookie', value: 'SessionToken=secret' },
      ],
      responseCookies: [{ name: 'SessionToken', value: 'secret' }],
    }),
    entry({
      method: 'PUT',
      url: 'https://portal.example/api/clients/42',
      requestCookies: [{ name: 'SessionToken', value: 'secret' }],
      requestHeaders: [{ name: 'Content-Type', value: 'application/json' }],
      postData: { mimeType: 'application/json', text: '{"status":"active","client_id":42}' },
      status: 204,
      content: { mimeType: 'application/json', size: 0 },
    }),
    entry({
      method: 'GET',
      url: 'https://portal.example/api/clients/42?page=1&limit=25',
      requestCookies: [{ name: 'SessionToken', value: 'secret' }],
      status: 200,
      content: { mimeType: 'application/json', size: 40, text: '{"status":"active","client_id":42}' },
    }),
  ] } }
  return importWebHarEvidence(har, {
    sourceSha256: HASH,
    targetOrigins: ['https://portal.example'],
    pathLiterals: ['clients', 'home', 'start'],
  })
}

test('builds a target-neutral native interaction contract from redacted web evidence', () => {
  const evidence = webEvidence()
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })

  assert.equal(assertValidNativeInteractionContract(contract), contract)
  assert.equal(contract.schema_version, '1.1.0')
  assert.equal(validateNativeSchema(contract), true)
  assert.equal(contract.status, 'DRAFT_OBSERVED')
  assert.equal(contract.generated_client_status, 'CONTRACT_ONLY')
  assert.equal(contract.security_verdict, 'NOT_ASSESSED')
  assert.equal(contract.subjects.origins[0], 'https://portal.example')
  assert.equal(contract.basis.web_session_evidence_sha256.length, 1)
  assert.equal(contract.auth_flows.length, 1)
  assert.deepEqual(contract.auth_flows[0].steps.map(({ request_action: action }) => action), [
    'CREDENTIAL_SUBMIT',
    'AUTH_REQUEST',
    'AUTHENTICATED_REQUEST',
    'AUTHENTICATED_REQUEST',
  ])
  assert.deepEqual(contract.auth_flows[0].steps[0].response_transitions, [
    'CREDENTIAL_CARRIER_OBSERVED',
    'REDIRECT_DESTINATION_OBSERVED',
  ])

  const write = contract.endpoints.find(({ method }) => method === 'PUT')
  assert.equal(write.path_template, '/api/clients/{integer}')
  assert.deepEqual(write.side_effect, { classification: 'WRITE_CANDIDATE', basis: 'HTTP_METHOD_ONLY' })
  assert.equal(write.write_verification, 'FOLLOWUP_READ_SAME_TEMPLATE_OBSERVED')
  assert.deepEqual(write.request.fields.map(({ name }) => name), ['client_id', 'status'])
  assert.equal(write.exchanges.length, 1)
  assert.deepEqual(write.exchanges[0].request, {
    action: 'AUTHENTICATED_REQUEST',
    action_basis: 'OBSERVED_CARRIERS',
    credential_carriers: ['cookie:SessionToken'],
  })
  assert.deepEqual(write.exchanges[0].response, {
    status: 204,
    credential_carriers: [],
    destinations: [],
  })

  const read = contract.endpoints.find(({ method }) => method === 'GET')
  assert.equal(read.pagination, 'OFFSET_OR_PAGE_PARAMETERS_OBSERVED')
  assert.deepEqual(read.side_effect, { classification: 'READ_CANDIDATE', basis: 'HTTP_METHOD_ONLY' })
  assert.deepEqual(read.request.query_parameters.map(({ name }) => name), ['limit', 'page'])
  assert.deepEqual(read.auth.request_cookie_names, ['SessionToken'])

  const login = contract.endpoints.find(({ path_template: path }) => path === '/auth/login')
  assert.equal(login.redirects[0].source, 'RESPONSE_BODY_FIELD')
  assert.equal(login.redirects[0].field_path, 'nextUrl')
  assert.equal(login.exchanges[0].evidence_ref, contract.auth_flows[0].steps[0].evidence_ref)
  assert.equal(login.exchanges[0].capture_id, contract.auth_flows[0].capture_id)
  assert.equal(login.exchanges[0].sequence, contract.auth_flows[0].steps[0].sequence)
  assert.deepEqual(login.exchanges[0].response.destinations, contract.auth_flows[0].steps[0].destination_candidates)

  const serialized = canonicalNativeInteractionContract(contract)
  for (const secret of ['alice', 'secret', 'active', '42']) {
    assert.equal(serialized.includes(`\"${secret}\"`), false, secret)
  }
  assert.match(digestNativeInteractionContract(contract), /^[a-f0-9]{64}$/)
  assert.equal(contract.redaction.value_like_names_masked, true)
})

test('released native contract 1.0.0 fixture retains exact HAR provenance shape', () => {
  const current = buildNativeInteractionContract({
    webSessionEvidence: [webEvidence()],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.equal(current.schema_version, '1.1.0')
  assert.equal(validateNativeSchema(current), true)

  const legacy = JSON.parse(readFileSync(new URL(
    './fixtures/compat/0.12/native-interaction-contract-1.0.0.json',
    import.meta.url,
  ), 'utf8'))
  const before = stableJson(legacy, 0)
  assert.equal(assertValidNativeInteractionContract(legacy), legacy)
  assert.equal(stableJson(legacy, 0), before)
  assert.equal(validateNativeSchema(legacy), true)
  assert.deepEqual(legacy.endpoints[0].discovered_via, ['WEB_HAR'])
  assert.equal(Object.hasOwn(legacy.endpoints[0].exchanges[0], 'provenance'), false)

  const missingLegacyProvenance = structuredClone(legacy)
  delete missingLegacyProvenance.endpoints[0].discovered_via
  rebindContractId(missingLegacyProvenance)
  assert.throws(
    () => assertValidNativeInteractionContract(missingLegacyProvenance),
    /provenance|missing/i,
  )
  assert.equal(validateNativeSchema(missingLegacyProvenance), false)

  const widenedLegacyExchange = structuredClone(legacy)
  widenedLegacyExchange.endpoints[0].exchanges[0].provenance = 'WEB_HAR'
  rebindContractId(widenedLegacyExchange)
  assert.throws(
    () => assertValidNativeInteractionContract(widenedLegacyExchange),
    /missing|unknown/i,
  )
  assert.equal(validateNativeSchema(widenedLegacyExchange), false)

  for (const remove of [
    (contract) => { delete contract.endpoints[0].discovered_via },
    (contract) => { delete contract.endpoints[0].exchanges[0].provenance },
  ]) {
    const incomplete = structuredClone(current)
    remove(incomplete)
    rebindContractId(incomplete)
    assert.throws(() => assertValidNativeInteractionContract(incomplete), /provenance|missing/i)
    assert.equal(validateNativeSchema(incomplete), false)
  }
})

test('released 1.0 contracts retain historical route-derived auth semantics without changing current classification', () => {
  const legacy = JSON.parse(readFileSync(new URL(
    './fixtures/compat/0.12/native-interaction-contract-1.0.0-retired-auth-semantics.json',
    import.meta.url,
  ), 'utf8'))
  const before = stableJson(legacy, 0)

  assert.equal(assertValidNativeInteractionContract(legacy), legacy)
  assert.equal(stableJson(legacy, 0), before)
  assert.equal(validateNativeSchema(legacy), true, JSON.stringify(validateNativeSchema.errors))
  assert.match(digestNativeInteractionContract(legacy), /^[a-f0-9]{64}$/u)
  assert.equal(legacy.endpoints[0].protocol_role, 'AUTH')
  assert.deepEqual(legacy.endpoints[0].side_effect, { basis: 'AUTH_FLOW', classification: 'UNKNOWN' })
  assert.deepEqual(legacy.endpoints[0].exchanges[0].request, {
    action: 'AUTH_REQUEST',
    action_basis: 'INFERRED_PATH',
    credential_carriers: ['body:UserName'],
  })

  const genericizedLegacyAuth = structuredClone(legacy)
  const genericPath = '/workspacealpha'
  const endpoint = genericizedLegacyAuth.endpoints[0]
  endpoint.path_template = genericPath
  genericizedLegacyAuth.subjects.path_literals = ['workspacealpha']
  endpoint.endpoint_id = `endpoint:${createHash('sha256').update(`${endpoint.origin}\n${endpoint.method}\n${genericPath}`).digest('hex').slice(0, 32)}`
  genericizedLegacyAuth.auth_flows[0].steps[0].endpoint_id = endpoint.endpoint_id
  rebindContractId(genericizedLegacyAuth)
  assert.throws(
    () => assertValidNativeInteractionContract(genericizedLegacyAuth),
    /request action|protocol role|side effect/i,
  )

  const brokenGraph = structuredClone(legacy)
  brokenGraph.auth_flows[0].steps[0].request_action = 'APPLICATION_REQUEST'
  brokenGraph.auth_flows[0].steps[0].request_action_basis = 'UNCLASSIFIED'
  rebindContractId(brokenGraph)
  assert.throws(
    () => assertValidNativeInteractionContract(brokenGraph),
    /request action|auth flow request metadata/i,
  )

  const generic = JSON.parse(readFileSync(new URL(
    './fixtures/compat/0.12/native-interaction-contract-1.0.0.json',
    import.meta.url,
  ), 'utf8'))
  const semanticForgeries = [
    (contract) => {
      contract.endpoints[0].exchanges[0].request.action = 'AUTH_REQUEST'
      contract.endpoints[0].exchanges[0].request.action_basis = 'INFERRED_PATH'
    },
    (contract) => {
      contract.endpoints[0].protocol_role = 'AUTH'
      contract.endpoints[0].side_effect = { basis: 'AUTH_FLOW', classification: 'UNKNOWN' }
    },
    (contract) => {
      contract.endpoints[0].protocol_role = 'AUTH'
      contract.endpoints[0].side_effect = { basis: 'AUTH_FLOW', classification: 'UNKNOWN' }
      contract.endpoints[0].exchanges[0].request.action = 'AUTH_REQUEST'
      contract.endpoints[0].exchanges[0].request.action_basis = 'INFERRED_PATH'
    },
  ]
  for (const forge of semanticForgeries) {
    const changed = structuredClone(generic)
    forge(changed)
    rebindContractId(changed)
    assert.throws(
      () => assertValidNativeInteractionContract(changed),
      /request action|protocol role|side effect/i,
    )
  }

  const current = structuredClone(legacy)
  current.schema_version = '1.1.0'
  for (const endpoint of current.endpoints) {
    for (const exchange of endpoint.exchanges) exchange.provenance = 'WEB_HAR'
  }
  rebindContractId(current)
  assert.equal(validateNativeSchema(current), true, JSON.stringify(validateNativeSchema.errors))
  assert.throws(
    () => assertValidNativeInteractionContract(current),
    /request action|protocol role|side effect/i,
  )
})

test('contract records linked native evidence without upgrading unsupported observations', () => {
  const reverseEvidence = {
    schema_version: '1.0.0',
    kind: 'red-team-audit/reverse-evidence',
    protocol: 'reverse-evidence-v1',
    run_id: 'reverse:0123456789abcdef0123456789abcdef',
    engine: 'ghidra',
    profile_id: 'ghidra-headless-fixed-export-v1',
    started_at: '2026-09-11T12:00:00.000Z',
    finished_at: '2026-09-11T12:00:01.000Z',
    artifact: { kind: 'native-executable', path: 'bin/app.exe', sha256: 'c'.repeat(64), size_bytes: 4096 },
    tool: { name: 'Ghidra', version: '12.1.3', invocation_sha256: 'd'.repeat(64) },
    limits: { timeout_ms: 300000, max_output_bytes: 8192, max_observations: 100 },
    status: 'SUCCEEDED',
    target_execution: 'NOT_PERFORMED',
    security_verdict: 'NOT_ASSESSED',
    applied_to_audit_bundle: false,
    observations: [
      {
        type: 'program-summary', executable_format: 'Portable Executable (PE)',
        executable_sha256: 'c'.repeat(64), language_id: 'x86:LE:64:default',
        compiler_spec_id: 'windows', image_base: '140000000', minimum_address: '140001000',
        maximum_address: '140001100', available_functions: 0, emitted_functions: 0,
        truncated: false,
      },
      {
        type: 'protocol-summary', network_import_limit: 512,
        references_per_import_limit: 128, external_functions_scanned: 0,
        matching_network_imports: 0, emitted_network_imports: 0,
        external_function_scan_truncated: false, network_imports_truncated: false,
        string_record_limit: 100000, string_records_scanned: 0, string_values_scanned: 0,
        truncated_string_values: 0, string_scan_truncated: false, endpoint_limit: 512,
        endpoint_candidates: 0, emitted_endpoints: 0, endpoints_truncated: false,
        auth_hint_limit: 512, auth_hint_candidates: 0, emitted_auth_hints: 0,
        auth_hints_truncated: false,
      },
    ],
    gaps: [],
    cleanup: { attempted: true, verified: true },
  }
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [webEvidence()],
    reverseEvidence: [reverseEvidence],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.deepEqual(contract.subjects.artifact_sha256, ['c'.repeat(64)])
  assert.equal(contract.basis.reverse_evidence_sha256.length, 1)
  assert.equal(contract.gaps.some(({ code }) => code === 'NATIVE_OBSERVATIONS_REQUIRE_CORRELATION'), true)
})

test('strict contract rejects value-bearing fields and unsupported claims', () => {
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [webEvidence()],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const forged = structuredClone(contract)
  forged.endpoints[0].request.query_parameters.push({ name: 'token', types: ['string'], value: 'secret' })
  assert.throws(() => assertValidNativeInteractionContract(forged), /field|parameter|invalid/i)
  assert.throws(
    () => assertValidNativeInteractionContract({ ...contract, generated_client_status: 'READY' }),
    /client status/i,
  )
  for (const mutate of [
    (value) => { value.endpoints[0].endpoint_id = `endpoint:${'0'.repeat(32)}` },
    (value) => { value.endpoints[0].method = 'AliceSecret' },
    (value) => { value.endpoints[0].path_template = '/resources/Alice-Smith' },
    (value) => { value.auth_flows[0].steps[0].inputs = ['actual-secret-value'] },
  ]) {
    const changed = structuredClone(contract)
    mutate(changed)
    assert.throws(() => assertValidNativeInteractionContract(changed))
  }
})

test('write-followup and retry hints never correlate across captures', () => {
  const mutation = importWebHarEvidence({ log: { entries: [entry({
    method: 'PUT', url: 'https://portal.example/api/clients/1', status: 204,
  })] } }, { sourceSha256: '1'.repeat(64), targetOrigins: ['https://portal.example'] })
  const unrelatedRead = importWebHarEvidence({ log: { entries: [entry({
    method: 'GET', url: 'https://portal.example/api/clients/999', status: 200,
  })] } }, { sourceSha256: '2'.repeat(64), targetOrigins: ['https://portal.example'] })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [mutation, unrelatedRead], reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const write = contract.endpoints.find(({ method }) => method === 'PUT')
  assert.equal(write.write_verification, 'NOT_OBSERVED')
})

test('side effects are classified independently of the HTTP verb without retaining action values', () => {
  const evidence = importWebHarEvidence({ log: { entries: [entry({
    method: 'GET', url: 'https://portal.example/api/clients/1?action=delete', status: 200,
  })] } }, { sourceSha256: '3'.repeat(64), targetOrigins: ['https://portal.example'] })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.deepEqual(contract.endpoints[0].side_effect, {
    classification: 'WRITE_CANDIDATE',
    basis: 'SEMANTIC_ACTION_CLASS',
  })
  assert.equal(canonicalNativeInteractionContract(contract).includes('delete'), false)
})

test('an unclassified method override cannot inherit read semantics or automatic retry safety', () => {
  const entries = [500, 200].map((status) => entry({
    method: 'GET',
    url: 'https://portal.example/api/read?_method=CUSTOM',
    status,
  }))
  const evidence = importWebHarEvidence({ log: { entries } }, {
    sourceSha256: '7'.repeat(64),
    targetOrigins: ['https://portal.example'],
    pathLiterals: ['api', 'read'],
  })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })

  assert.deepEqual(contract.endpoints[0].side_effect, {
    classification: 'UNKNOWN',
    basis: 'SEMANTIC_ACTION_CLASS',
  })
  assert.equal(contract.endpoints[0].retry, 'RETRY_SEQUENCE_OBSERVED')
})

test('a standard auth callback is classified without retaining its values', () => {
  const evidence = importWebHarEvidence({ log: { entries: [entry({
    method: 'POST',
    url: 'https://portal.example/auth/callback',
    postData: {
      mimeType: 'application/x-www-form-urlencoded',
      params: [{ name: 'UserName', value: 'alice' }],
    },
    status: 200,
  })] } }, { sourceSha256: '4'.repeat(64), targetOrigins: ['https://portal.example'] })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.equal(contract.endpoints[0].path_template, '/auth/callback')
  assert.equal(contract.endpoints[0].protocol_role, 'AUTH')
  assert.equal(contract.auth_flows[0].steps[0].request_action, 'AUTH_REQUEST')
  assert.equal(canonicalNativeInteractionContract(contract).includes('alice'), false)
})

test('contract generation is deterministic across distinct evidence input order', () => {
  const makeEvidence = (hash, page) => importWebHarEvidence({ log: { entries: [entry({
    method: 'GET',
    url: `https://portal.example/api/clients/1?page=${page}`,
    status: 200,
  })] } }, { sourceSha256: hash.repeat(64), targetOrigins: ['https://portal.example'] })
  const first = makeEvidence('5', '1')
  const second = makeEvidence('6', 'next')
  const options = { reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z' }
  assert.deepEqual(
    buildNativeInteractionContract({ ...options, webSessionEvidence: [first, second] }),
    buildNativeInteractionContract({ ...options, webSessionEvidence: [second, first] }),
  )
  assert.throws(() => buildNativeInteractionContract({
    ...options,
    webSessionEvidence: [first, structuredClone(first)],
  }), /distinct|capture|observation/i)
})

test('contract validator rejects forged scope and derived endpoint states', () => {
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [webEvidence()], reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const mutations = [
    (value) => { value.endpoints.find(({ method }) => method === 'GET').write_verification = 'NOT_OBSERVED' },
    (value) => { value.endpoints.find(({ method }) => method === 'GET').pagination = 'CURSOR_PARAMETER_OBSERVED' },
    (value) => { value.endpoints.find(({ redirects }) => redirects.length > 0).redirects[0].origin = 'https://other.example' },
    (value) => { value.auth_flows.push(structuredClone(value.auth_flows[0])) },
    (value) => { value.endpoints[1].evidence_refs = [...value.endpoints[0].evidence_refs] },
  ]
  for (const mutate of mutations) {
    const changed = structuredClone(contract)
    mutate(changed)
    assert.throws(() => assertValidNativeInteractionContract(changed))
  }
})

test('ordinary cookies do not create credential carriers or authentication flows', () => {
  const evidence = importWebHarEvidence({ log: { entries: [entry({
    method: 'GET',
    url: 'https://portal.example/preferences',
    requestCookies: [{ name: 'theme', value: 'dark' }],
    status: 200,
  })] } }, { sourceSha256: '7'.repeat(64), targetOrigins: ['https://portal.example'] })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.equal(contract.endpoints[0].auth.request_carriers.length, 0)
  assert.equal(contract.auth_flows.length, 0)
})

test('correlates a unique response-provided auth destination within three later observations', () => {
  const evidence = importWebHarEvidence({ log: { entries: [
    entry({
      method: 'POST', url: 'https://portal.example/auth/login', status: 200,
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'Password', value: 'secret' }] },
      content: { mimeType: 'application/json', size: 80, text: '{"docsUrl":"/docs","nextUrl":"/home"}' },
    }),
    entry({ method: 'GET', url: 'https://portal.example/ping', status: 200 }),
    entry({ method: 'GET', url: 'https://portal.example/assets', status: 200 }),
    entry({ method: 'GET', url: 'https://portal.example/home', status: 200 }),
  ] } }, {
    sourceSha256: '8'.repeat(64), targetOrigins: ['https://portal.example'],
    pathLiterals: ['assets', 'docs', 'home', 'ping'],
  })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const login = contract.auth_flows[0].steps[0]
  assert.equal(login.destination_candidates.length, 2)
  assert.equal(login.destination_correlation, 'UNIQUE_WITHIN_3_STEPS')
  assert.equal(login.destination.field_path, 'nextUrl')
  assert.equal(login.next_observation_id, contract.auth_flows[0].steps[3].evidence_ref)
})

test('validator rejects forged auth metadata even when the content-bound id is recomputed', () => {
  const mutations = [
    (value) => { value.auth_flows[0].steps[0].response_status = 418 },
    (value) => { value.auth_flows[0].steps[0].inputs = ['cookie:SessionToken'] },
    (value) => { value.auth_flows[0].steps[0].next_observation_id = value.auth_flows[0].steps.at(-1).evidence_ref },
    (value) => {
      value.endpoints[0].response.fields[0].name = 'test@example.com'
      value.endpoints[0].response.fields[0].path = 'test@example.com'
    },
  ]
  for (const mutate of mutations) {
    const contract = buildNativeInteractionContract({
      webSessionEvidence: [webEvidence()], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
    })
    mutate(contract)
    rebindContractId(contract)
    assert.throws(() => assertValidNativeInteractionContract(contract))
  }
})

test('auth steps bind to one exact endpoint exchange instead of aggregate endpoint facets', () => {
  const evidence = importWebHarEvidence({ log: { entries: [
    entry({
      method: 'POST', url: 'https://portal.example/auth/login', status: 401,
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'Password', value: 'first' }] },
    }),
    entry({
      method: 'POST', url: 'https://portal.example/auth/login', status: 200,
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'Password', value: 'second' }] },
      responseHeaders: [{ name: 'Set-Cookie', value: 'SessionCookie=secret' }],
      responseCookies: [{ name: 'SessionCookie', value: 'secret' }],
      content: { mimeType: 'application/json', size: 40, text: '{"nextUrl":"/home"}' },
    }),
    entry({ method: 'GET', url: 'https://portal.example/home', status: 200 }),
  ] } }, {
    sourceSha256: '9'.repeat(64),
    targetOrigins: ['https://portal.example'],
    pathLiterals: ['home'],
  })
  const original = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const login = original.endpoints.find(({ path_template: path }) => path === '/auth/login')
  assert.equal(login.exchanges.length, 2)
  assert.deepEqual(login.response.statuses, [200, 401])
  assert.deepEqual(login.auth.response_carriers, ['cookie:SessionCookie'])

  const mutations = [
    (contract) => { contract.auth_flows[0].steps[0].response_status = 200 },
    (contract) => { contract.auth_flows[0].steps[0].outputs = ['cookie:SessionCookie'] },
    (contract) => { contract.auth_flows[0].steps[0].sequence = 2 },
    (contract) => { contract.endpoints.find(({ path_template: path }) => path === '/auth/login').exchanges[0].response.status = 200 },
    (contract) => { contract.endpoints.find(({ path_template: path }) => path === '/auth/login').exchanges[0].request.action = 'AUTH_REQUEST' },
    (contract) => { contract.endpoints.find(({ path_template: path }) => path === '/auth/login').exchanges[0].unexpected = true },
  ]
  for (const mutate of mutations) {
    const changed = structuredClone(original)
    mutate(changed)
    rebindContractId(changed)
    assert.throws(() => assertValidNativeInteractionContract(changed), /exchange|exact|request|response|field|sequence|identity/i)
  }
})

test('redacted destination path templates never correlate different concrete paths', () => {
  const evidence = importWebHarEvidence({ log: { entries: [
    entry({
      method: 'POST', url: 'https://portal.example/auth/login', status: 200,
      postData: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'Password', value: 'secret' }] },
      content: { mimeType: 'application/json', size: 50, text: '{"nextUrl":"/tenant/Alice"}' },
    }),
    entry({ method: 'GET', url: 'https://portal.example/tenant/Bob', status: 200 }),
  ] } }, {
    sourceSha256: 'a'.repeat(64),
    targetOrigins: ['https://portal.example'],
    pathLiterals: ['tenant'],
  })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const login = contract.auth_flows[0].steps[0]
  assert.equal(login.destination_candidates[0].path_template, '/tenant/{segment}')
  assert.equal(contract.auth_flows[0].steps[1].endpoint_id, contract.endpoints.find(({ path_template: path }) => path === '/tenant/{segment}').endpoint_id)
  assert.equal(login.destination_correlation, 'OBSERVED_NOT_LINKED')
  assert.equal(login.destination.path_template, '/tenant/{segment}')
  assert.equal(login.next_observation_id, null)
  assert.equal(login.redirect_endpoint_id, null)
  assert.equal(contract.gaps.some(({ code }) => code === 'REDACTED_DESTINATION_CORRELATION_UNPROVEN'), true)

  const forged = structuredClone(contract)
  const next = forged.auth_flows[0].steps[1]
  forged.auth_flows[0].steps[0].destination_correlation = 'UNIQUE_WITHIN_3_STEPS'
  forged.auth_flows[0].steps[0].next_observation_id = next.evidence_ref
  forged.auth_flows[0].steps[0].redirect_endpoint_id = next.endpoint_id
  rebindContractId(forged)
  assert.throws(
    () => assertValidNativeInteractionContract(forged),
    /destination correlation|transition link/i,
  )
})

test('endpoint exchange lists are bounded independently of aggregate facets', () => {
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [webEvidence()], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  })
  const endpoint = contract.endpoints[0]
  endpoint.exchanges = Array(10_001).fill(endpoint.exchanges[0])
  rebindContractId(contract)
  assert.throws(() => assertValidNativeInteractionContract(contract), /exchange limit|exchanges are invalid/i)
})

test('contract construction rejects aggregate entry growth before flattening', () => {
  const evidence = webEvidence()
  evidence.entries = Array(20_001).fill(evidence.entries[0])
  assert.throws(() => buildNativeInteractionContract({
    webSessionEvidence: [evidence], reverseEvidence: [], generatedAt: '2026-09-11T12:01:00.000Z',
  }), /aggregate entry limit/i)
})

test('contract preserves source-capture shape omission gaps', () => {
  const response = Object.fromEntries(Array.from({ length: 1_025 }, (_, index) => [`field_${index}`, index]))
  const evidence = importWebHarEvidence({ log: { entries: [entry({
    method: 'GET',
    url: 'https://portal.example/api',
    content: {
      mimeType: 'application/json',
      size: 16_000,
      text: JSON.stringify(response),
    },
  })] } }, {
    sourceSha256: 'd'.repeat(64),
    targetOrigins: ['https://portal.example'],
  })
  assert.equal(evidence.gaps.some(({ code }) => code === 'BODY_FIELDS_TRUNCATED'), true)

  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  assert.equal(
    contract.gaps.some(({ code }) => code === 'WEB_EVIDENCE_BODY_FIELDS_TRUNCATED'),
    true,
  )
})

test('GET, HEAD, and OPTIONS without write indicators classify as READ_CANDIDATE via HTTP_METHOD_ONLY', () => {
  const evidence = importWebHarEvidence({ log: { entries: [
    entry({ method: 'GET', url: 'https://portal.example/api/items/42', status: 200 }),
    entry({ method: 'HEAD', url: 'https://portal.example/api/items/42', status: 200 }),
    entry({ method: 'OPTIONS', url: 'https://portal.example/api/items/42', status: 204 }),
  ] } }, {
    sourceSha256: 'e'.repeat(64),
    targetOrigins: ['https://portal.example'],
    pathLiterals: ['items'],
  })
  const contract = buildNativeInteractionContract({
    webSessionEvidence: [evidence],
    reverseEvidence: [],
    generatedAt: '2026-09-11T12:01:00.000Z',
  })
  for (const method of ['GET', 'HEAD', 'OPTIONS']) {
    const endpoint = contract.endpoints.find((item) => item.method === method)
    assert.deepEqual(endpoint.side_effect, {
      classification: 'READ_CANDIDATE',
      basis: 'HTTP_METHOD_ONLY',
    }, method)
  }
})
