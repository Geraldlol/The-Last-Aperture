import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { decideScope } from '../scripts/lib/bounty-scope-kernel.mjs'

const CASES_URL = new URL('../fixtures/bounty/scope-kernel-cases.json', import.meta.url)
const suite = JSON.parse(readFileSync(CASES_URL, 'utf8'))

const ADVERSARIAL_PATH_SCOPE = {
  scope_rules: {
    allow: [
      {
        rule_id: 'allow-api',
        host_kind: 'exact',
        host: 'api.example.com',
        path_prefix: '/api',
      },
    ],
    deny: [
      {
        rule_id: 'deny-api-admin',
        host_kind: 'exact',
        host: 'api.example.com',
        path_prefix: '/api/admin',
      },
    ],
  },
}

const ADVERSARIAL_EXTRA_CASES = [
  {
    case_id: 'ipv4-mapped-loopback-dotted-denied',
    candidate: 'http://[::ffff:127.0.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-loopback-hex-denied',
    candidate: 'http://[::ffff:7f00:1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-metadata-dotted-denied',
    candidate: 'http://[::ffff:169.254.169.254]/latest/meta-data/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-metadata-hex-denied',
    candidate: 'http://[::ffff:a9fe:a9fe]/latest/meta-data/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-rfc1918-10-denied',
    candidate: 'http://[::ffff:10.0.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-rfc1918-192-denied',
    candidate: 'http://[::ffff:192.168.1.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-rfc1918-172-denied',
    candidate: 'http://[::ffff:172.16.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'ipv4-mapped-cgnat-100-64-denied',
    candidate: 'http://[::ffff:100.64.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'nat64-private-loopback-denied',
    candidate: 'http://[64:ff9b::127.0.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'nat64-private-metadata-denied',
    candidate: 'http://[64:ff9b::169.254.169.254]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'nat64-private-rfc1918-denied',
    candidate: 'http://[64:ff9b::10.0.0.1]/',
    expect: 'DENY',
    expect_reason: 'private-target-not-sealed',
  },
  {
    case_id: 'percent-encoded-slash-traversal-escape-denied',
    candidate: 'https://api.example.com/api/v1%2f..%2f..%2fadmin',
    scope: ADVERSARIAL_PATH_SCOPE,
    expect: 'DENY',
    expect_reason: 'candidate-unlisted',
  },
  {
    case_id: 'percent-encoded-uppercase-slash-traversal-escape-denied',
    candidate: 'https://api.example.com/api/v1%2F..%2F..%2Fadmin',
    scope: ADVERSARIAL_PATH_SCOPE,
    expect: 'DENY',
    expect_reason: 'candidate-unlisted',
  },
  {
    case_id: 'percent-encoded-dot-and-slash-traversal-escape-denied',
    candidate: 'https://api.example.com/api/v1%2f%2e%2e%2f%2e%2e%2fadmin',
    scope: ADVERSARIAL_PATH_SCOPE,
    expect: 'DENY',
    expect_reason: 'candidate-unlisted',
  },
  {
    case_id: 'percent-encoded-slash-segment-split-deny-preserved',
    candidate: 'https://api.example.com/api/admin%2fsecret/../users',
    scope: ADVERSARIAL_PATH_SCOPE,
    expect: 'DENY',
    expect_reason: 'explicit-deny-rule',
  },
]

const allCases = [...suite.cases, ...ADVERSARIAL_EXTRA_CASES]

test('fixture suite is well formed', () => {
  assert.equal(suite.kind, 'red-team-audit/bounty-scope-kernel-cases')
  assert.ok(suite.cases.length >= 35)
  const ids = allCases.map((entry) => entry.case_id)
  assert.equal(new Set(ids).size, ids.length, 'case ids must be unique')
})

for (const entry of allCases) {
  test(`scope kernel case: ${entry.case_id}`, () => {
    const result = decideScope(entry.scope ?? suite.scope, entry.candidate)
    assert.equal(result.decision, entry.expect, `${entry.candidate} decision`)
    assert.equal(result.reason, entry.expect_reason, `${entry.candidate} reason`)
  })
}

test('listed IPv4-mapped IPv6 and NAT64 private addresses remain denied unless sealed', () => {
  const explicitAllowScope = {
    scope_rules: {
      allow: [
        { rule_id: 'allow-mapped-loopback', host_kind: 'ip', host: '::ffff:127.0.0.1' },
        { rule_id: 'allow-mapped-meta', host_kind: 'ip', host: '::ffff:169.254.169.254' },
        { rule_id: 'allow-nat64-rfc1918', host_kind: 'ip', host: '64:ff9b::10.0.0.1' },
      ],
      deny: [],
    },
  }
  for (const candidate of [
    'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/',
    'http://[::ffff:169.254.169.254]/',
    'http://[::ffff:a9fe:a9fe]/',
    'http://[64:ff9b::10.0.0.1]/',
  ]) {
    const result = decideScope(explicitAllowScope, candidate)
    assert.equal(result.decision, 'DENY', candidate)
    assert.equal(result.reason, 'private-target-not-sealed', candidate)
  }
})

test('no case in the suite reaches ALLOW by default', () => {
  const emptyScope = { scope_rules: { allow: [], deny: [] } }
  for (const entry of allCases) {
    assert.equal(decideScope(emptyScope, entry.candidate).decision, 'DENY', entry.case_id)
  }
})
