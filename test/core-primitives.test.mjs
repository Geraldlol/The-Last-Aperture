import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import * as zlib from 'node:zlib'

import {
  assertBoundaryEndpoint,
  assertSafeCliArguments,
  inspectReadOnlyEndpoint,
  writeAtomicFile,
} from '../scripts/lib/core/fs-safe.mjs'
import { decodeHttpBody } from '../scripts/lib/core/http-decompress.mjs'
import { probeProcessLiveness } from '../scripts/lib/core/lock.mjs'
import { canonicalJson, deepFreeze, sha256Hex } from '../scripts/lib/core/schema-registry.mjs'

test('assertSafeCliArguments allows // inside free-text flags while blocking UNC path args', () => {
  assert.doesNotThrow(() => {
    assertSafeCliArguments(['abort', 'C:\\local\\bundle', '--reason', '// operator comment'])
  })
  assert.doesNotThrow(() => {
    assertSafeCliArguments(['abort', 'C:\\local\\bundle', '--reason=// operator comment'])
  })
  assert.throws(
    () => assertSafeCliArguments(['plan', '\\\\attacker.example\\share\\repo']),
    /FILESYSTEM_ENDPOINT_NOT_LOCAL|must be a local filesystem path/,
  )
})

test('assertBoundaryEndpoint allows hard-linked read-only files while blocking mutable hardlinks', async (t) => {
  const dir = await fs.mkdtemp(join(tmpdir(), 'la-core-fs-'))
  t.after(() => fs.rm(dir, { recursive: true, force: true }))
  const file = join(dir, 'asset.json')
  await writeAtomicFile(file, '{"ok":true}')

  const multiLinkFs = {
    ...fs,
    lstat: async (target) => {
      const meta = await fs.lstat(target)
      return target.endsWith('asset.json') ? Object.assign(Object.create(meta), { nlink: 2 }) : meta
    },
  }

  const readOnly = await assertBoundaryEndpoint(dir, 'asset.json', {
    fileSystem: multiLinkFs,
    allowHardLinks: true,
  })
  assert.ok(readOnly.path.endsWith('asset.json'))

  await assert.rejects(
    () => assertBoundaryEndpoint(dir, 'asset.json', {
      fileSystem: multiLinkFs,
      allowHardLinks: false,
    }),
    { code: 'HARDLINK_REFUSED' },
  )

  const inspected = await inspectReadOnlyEndpoint(file)
  assert.ok(inspected.metadata.size > 0)
})

test('decodeHttpBody decompresses gzip, deflate, brotli, runtime-decoded bodies, and blocks bombs', () => {
  const payload = Buffer.from(JSON.stringify({ hello: 'world', count: 42 }), 'utf8')

  assert.deepEqual(decodeHttpBody(zlib.gzipSync(payload), 'gzip'), payload)
  assert.deepEqual(decodeHttpBody(zlib.deflateSync(payload), 'deflate'), payload)
  assert.deepEqual(decodeHttpBody(zlib.deflateRawSync(payload), 'deflate'), payload)
  assert.deepEqual(decodeHttpBody(zlib.brotliCompressSync(payload), 'br'), payload)

  // Browser fetch() already decompressed body while retaining content-encoding header
  assert.deepEqual(decodeHttpBody(payload, 'gzip', { decodedByRuntime: true }), payload)

  // Zip bomb defense
  const big = Buffer.alloc(64 * 1024, 'A')
  assert.throws(
    () => decodeHttpBody(zlib.gzipSync(big), 'gzip', { maxOutputBytes: 4096 }),
    { code: 'HTTP_BODY_LIMIT_EXCEEDED' },
  )
})

test('probeProcessLiveness and schema-registry helpers behave deterministically', () => {
  assert.equal(probeProcessLiveness(process.pid).alive, true)
  assert.equal(probeProcessLiveness(-1).alive, false)

  const frozen = deepFreeze({ b: 1, a: { d: 4, c: 3 } })
  assert.equal(Object.isFrozen(frozen.a), true)
  assert.equal(canonicalJson(frozen), '{"a":{"c":3,"d":4},"b":1}')
  assert.equal(sha256Hex('abc').length, 64)
})
