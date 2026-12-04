import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  createHttpReconRequestHeaderDescriptor,
  parseHttpReconHeaderInput,
  resolveHttpReconRequestHeaders,
} from '../scripts/lib/http-recon-request-headers.mjs'

const CASES = [
  ['cors-hostile-origin-get-v1', 'GET', { origin: 'https://red-team-audit.invalid' }],
  ['x-forwarded-for-loopback-v1', 'GET', { 'x-forwarded-for': '127.0.0.1' }],
  ['x-real-ip-loopback-v1', 'GET', { 'x-real-ip': '127.0.0.1' }],
  ['forwarded-loopback-https-v1', 'GET', { forwarded: 'for=127.0.0.1;proto=https' }],
  ['x-http-method-override-get-v1', 'OPTIONS', { 'x-http-method-override': 'GET' }],
]

test('diagnostic header profiles resolve only fixed controller-owned values', () => {
  for (const [profile, method, expected] of CASES) {
    const descriptor = createHttpReconRequestHeaderDescriptor({ profile, method })
    assert.deepEqual(descriptor.names, Object.keys(expected).sort())
    assert.match(descriptor.header_set_sha256, /^[a-f0-9]{64}$/)
    assert.equal(JSON.stringify(descriptor).includes(Object.values(expected)[0]), false)
    assert.deepEqual(resolveHttpReconRequestHeaders({ descriptor, method }), expected)
  }
})

test('unknown, method-mismatched, and forged profiles fail closed', () => {
  assert.throws(
    () => createHttpReconRequestHeaderDescriptor({ profile: 'arbitrary-header-v1', method: 'GET' }),
    /profile/i,
  )
  assert.throws(
    () => createHttpReconRequestHeaderDescriptor({
      profile: 'x-http-method-override-get-v1',
      method: 'GET',
    }),
    /method/i,
  )
  const descriptor = createHttpReconRequestHeaderDescriptor({
    profile: 'x-forwarded-for-loopback-v1',
    method: 'GET',
  })
  descriptor.header_set_sha256 = '0'.repeat(64)
  assert.throws(
    () => resolveHttpReconRequestHeaders({ descriptor, method: 'GET' }),
    /descriptor|digest/i,
  )
})

test('custom request headers are hash-bound while hop-by-hop and smuggling headers fail closed', () => {
  const parsed = parseHttpReconHeaderInput('X-Probe-Token: alpha-123')
  assert.deepEqual(parsed, ['x-probe-token', 'alpha-123'])

  const descriptor = createHttpReconRequestHeaderDescriptor({
    method: 'GET',
    customHeaders: ['X-Probe-Token: alpha-123', 'Accept: application/json'],
  })
  assert.equal(descriptor.profile, 'custom-headers-v1')
  assert.deepEqual(descriptor.names, ['accept', 'x-probe-token'])
  assert.deepEqual(resolveHttpReconRequestHeaders({ descriptor, method: 'GET' }), {
    accept: 'application/json',
    'x-probe-token': 'alpha-123',
  })

  for (const unsafeHeader of [
    'Host: evil.example',
    'Content-Length: 5',
    'Transfer-Encoding: chunked',
    'Connection: keep-alive',
    'Upgrade: websocket',
    'Proxy-Authorization: Basic dGVzdA==',
    'Bad Header : value',
    'X-Test: bad\r\nInjected: 1',
  ]) {
    assert.throws(
      () => parseHttpReconHeaderInput(unsafeHeader),
      /header|forbidden|smuggling|hop-by-hop|whitespace|control/i,
      unsafeHeader,
    )
  }
})
