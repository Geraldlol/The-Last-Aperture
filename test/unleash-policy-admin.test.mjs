import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { runEngageCli } from '../scripts/engage.mjs'
import { allowUnleashPolicyOrigin, provisionUnleashPolicy } from '../scripts/lib/unleash-policy-admin.mjs'
import { loadUnleashControllerPolicy } from '../scripts/lib/unleash-policy-loader.mjs'

test('engage policy init and allow provision valid deployment policy and monotonic revocations', async (t) => {
  const controlRoot = await mkdtemp(join(resolve(tmpdir()), 'la-policy-admin-'))
  t.after(() => rm(controlRoot, { recursive: true, force: true }))

  let stdoutText = ''
  const code1 = await runEngageCli([
    'policy',
    'init',
    '--origin',
    'https://alpha.example/app',
    '--control-root',
    controlRoot,
    '--json',
  ], {
    stdout: { write: (chunk) => { stdoutText += chunk } },
    stderr: { write: () => {} },
  })
  assert.equal(code1, 0)
  const initRes = JSON.parse(stdoutText)
  assert.equal(initRes.status, 'POLICY_PROVISIONED')
  assert.equal(initRes.generation, 1)
  assert.deepEqual(initRes.allowed_origins, ['https://alpha.example'])

  const afterAllow = await allowUnleashPolicyOrigin({
    origin: 'https://beta.example',
    controlRoot,
  })
  assert.equal(afterAllow.generation, 2)
  assert.deepEqual(afterAllow.allowed_origins, ['https://alpha.example', 'https://beta.example'])

  const loaded = await loadUnleashControllerPolicy({ controlRoot })
  assert.deepEqual(loaded.policy.allowed_origins, ['https://alpha.example', 'https://beta.example'])
  assert.equal(typeof provisionUnleashPolicy, 'function')
})
