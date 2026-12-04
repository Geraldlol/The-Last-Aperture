import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { test } from 'node:test'

import { readSourceCheckInputs, SOURCE_CHECK_INPUT_LIMITS } from '../scripts/lib/source-check-input.mjs'
import { isSourceCheckRelativePath } from '../scripts/lib/source-check-path.mjs'

async function fixture(t, entries = {}) {
  const root = await fs.mkdtemp(join(tmpdir(), 'rta-source-input-'))
  t.after(() => fs.rm(root, { recursive: true, force: true }))
  for (const [path, content] of Object.entries(entries)) {
    await fs.mkdir(join(root, ...path.split('/').slice(0, -1)), { recursive: true })
    await fs.writeFile(join(root, path), content)
  }
  return root
}

function forbiddenFilesystem() {
  let operations = 0
  return {
    fileSystem: new Proxy({}, { get: () => async () => { operations += 1; throw new Error('I/O forbidden') } }),
    operations: () => operations,
  }
}

test('reads only the explicit supported files as inert source and preserves caller order', async (t) => {
  const root = await fixture(t, { 'src/a.js': 'throw new Error("do not execute")', 'b.mjs': '', 'c.cjs': 'module.exports = 1', 'private.txt': 'DO_NOT_READ' })
  const opened = []
  const result = await readSourceCheckInputs({ root, files: ['c.cjs', 'src/a.js', 'b.mjs'], fileSystem: {
    ...fs, open: async (path, flags) => { opened.push(path); return fs.open(path, flags) },
  } })
  assert.deepEqual(result, [
    { path: 'c.cjs', source: 'module.exports = 1' },
    { path: 'src/a.js', source: 'throw new Error("do not execute")' },
    { path: 'b.mjs', source: '' },
  ])
  assert.equal(opened.length, 3)
  assert.ok(!opened.some((path) => path.endsWith('private.txt')))
})

test('shared pure path validation accepts Unicode filenames and the reader preserves valid UTF-8', async (t) => {
  const path = 'src/\u043f\u0440\u0438\u0432\u0456\u0442-\u96ea.js'
  const source = 'export const greeting = "\u041f\u0440\u0438\u0432\u0456\u0442 \u96ea";'
  const root = await fixture(t, { [path]: source })
  assert.equal(isSourceCheckRelativePath(path), true)
  assert.equal(isSourceCheckRelativePath('file with spaces.js'), true)
  const result = await readSourceCheckInputs({ root, files: [path] })
  assert.deepEqual(result, [{ path, source }])
})

test('validates every path before any I/O, including remote syntax and portable aliases', async () => {
  const badPaths = ['', '.', '..', '../a.js', 'a/../b.js', './a.js', 'a//b.js', '/a.js', 'a\\b.js',
    'C:/a.js', 'a.js:stream', '\\\\remote\\share\\a.js', '//remote/share/a.js', '\\??\\C:\\a.js',
    'a\n.js', 'a\u202e.js', 'a*.js', 'a?.js', 'NUL.js', 'nested/COM1.js', 'LPT².js',
    'CONIN$.js', 'folder./a.js', 'folder /a.js', 'a.js ', 'a.js.', 'x'.repeat(4097)]
  for (const path of badPaths) {
    assert.equal(isSourceCheckRelativePath(path), false, JSON.stringify(path))
    const blocked = forbiddenFilesystem()
    await assert.rejects(readSourceCheckInputs({ root: resolve('not-opened'), files: ['valid.js', path], fileSystem: blocked.fileSystem }),
      (error) => error.code === 'SOURCE_CHECK_INPUT_INVALID' && !error.message.includes(path === '' ? 'secret-marker' : path))
    assert.equal(blocked.operations(), 0, `unexpected I/O for ${JSON.stringify(path)}`)
  }
})

test('rejects invalid roots and invalid or duplicate batches before I/O', async () => {
  const batches = [undefined, null, [], 'a.js', ['a.js', 'a.js'], Array(SOURCE_CHECK_INPUT_LIMITS.max_files + 1).fill('a.js'), ['a.js', null]]
  assert.equal(SOURCE_CHECK_INPUT_LIMITS.max_files, 1000)
  assert.equal(SOURCE_CHECK_INPUT_LIMITS.max_total_bytes, 32 * 1024 * 1024)
  for (const files of batches) {
    const blocked = forbiddenFilesystem()
    await assert.rejects(readSourceCheckInputs({ root: resolve('not-opened'), files, fileSystem: blocked.fileSystem }), { code: 'SOURCE_CHECK_INPUT_INVALID' })
    assert.equal(blocked.operations(), 0)
  }
  for (const root of [undefined, 'relative', '//remote/share', '\\\\remote\\share', '\\??\\C:\\private', `${resolve('bad')}\n`]) {
    const blocked = forbiddenFilesystem()
    await assert.rejects(readSourceCheckInputs({ root, files: ['a.js'], fileSystem: blocked.fileSystem }), { code: 'SOURCE_CHECK_INPUT_INVALID' })
    assert.equal(blocked.operations(), 0)
  }
  if (process.platform === 'win32') {
    const blocked = forbiddenFilesystem()
    await assert.rejects(readSourceCheckInputs({ root: resolve('not-opened'), files: ['a.js', 'A.JS'], fileSystem: blocked.fileSystem }), { code: 'SOURCE_CHECK_INPUT_INVALID' })
    assert.equal(blocked.operations(), 0)
  }
})

test('unsupported languages are explicit gaps without opening or statting files with unsupported extensions', async (t) => {
  const root = await fixture(t, { 'a.ts': 'export const ok: boolean = true;\n', 'b.mts': 'export {};\n', 'c.cts': 'module.exports = {};\n' })
  const tsRead = await readSourceCheckInputs({ root, files: ['a.ts', 'b.mts', 'c.cts'] })
  assert.equal(tsRead.length, 3)
  assert.ok(tsRead.every((item) => typeof item.source === 'string'))

  const files = ['b.tsx', 'c.jsx', 'secret.json']
  const touched = []
  const result = await readSourceCheckInputs({ root, files: [...files, 'no-extension'], fileSystem: {
    ...fs,
    lstat: async (path, opts) => { touched.push(path); return fs.lstat(path, opts) },
    open: async () => { throw new Error('unsupported input must not be opened') },
  } })
  assert.deepEqual(result.map((item) => item.path), [...files, 'no-extension'])
  assert.ok(result.every((item) => item.gap.code === 'UNSUPPORTED_LANGUAGE' && !Object.hasOwn(item, 'source')))
  assert.ok(!touched.some((path) => files.some((file) => path === join(root, file))))
})

test('missing and nonregular sources produce fixed non-disclosing gaps', async (t) => {
  const root = await fixture(t, { 'private.js': 'synthetic-marker' })
  await fs.mkdir(join(root, 'directory.js'))
  const result = await readSourceCheckInputs({ root, files: ['missing.js', 'directory.js'] })
  assert.ok(result.every((item) => item.gap.code === 'SOURCE_UNREADABLE'))
  assert.ok(!JSON.stringify(result).includes(root))
  const fake = await readSourceCheckInputs({ root, files: ['private.js'], fileSystem: {
    ...fs, open: async () => { throw new Error('DO_NOT_DISCLOSE_INTERNAL_SECRET') },
  } })
  assert.ok(!JSON.stringify(fake).includes('DO_NOT_DISCLOSE_INTERNAL_SECRET'))
})

test('a bad root fails with a fixed batch error', async (t) => {
  const root = await fixture(t, { 'file.js': '' })
  for (const invalidRoot of [join(root, 'missing'), join(root, 'file.js')]) {
    await assert.rejects(readSourceCheckInputs({ root: invalidRoot, files: ['a.js'] }),
      (error) => error.code === 'SOURCE_CHECK_ROOT_UNREADABLE' && !error.message.includes(root))
  }
})

test('size cap permits the exact boundary and does not open an oversized file', async (t) => {
  const root = await fixture(t, { 'exact.js': ' '.repeat(SOURCE_CHECK_INPUT_LIMITS.max_file_bytes), 'large.js': ' '.repeat(SOURCE_CHECK_INPUT_LIMITS.max_file_bytes + 1) })
  const opened = []
  const result = await readSourceCheckInputs({ root, files: ['exact.js', 'large.js'], fileSystem: {
    ...fs, open: async (path, flags) => { opened.push(path); return fs.open(path, flags) },
  } })
  assert.equal(result[0].source.length, SOURCE_CHECK_INPUT_LIMITS.max_file_bytes)
  assert.equal(result[1].gap.code, 'SOURCE_TOO_LARGE')
  assert.ok(!opened.includes(join(root, 'large.js')))
})

test('aggregate cap refuses excess source before opening and retains explicit gaps', async (t) => {
  const count = SOURCE_CHECK_INPUT_LIMITS.max_total_bytes / SOURCE_CHECK_INPUT_LIMITS.max_file_bytes
  const entries = Object.fromEntries(Array.from({ length: count + 1 }, (_, index) => [`${index}.js`, ' '.repeat(SOURCE_CHECK_INPUT_LIMITS.max_file_bytes)]))
  const root = await fixture(t, entries)
  const opened = []
  const result = await readSourceCheckInputs({ root, files: Object.keys(entries), fileSystem: {
    ...fs, open: async (path, flags) => { opened.push(path); return fs.open(path, flags) },
  } })
  assert.equal(result.filter((item) => Object.hasOwn(item, 'source')).length, count)
  assert.equal(result.at(-1).gap.code, 'SOURCE_TOTAL_LIMIT')
  assert.equal(opened.length, count)
})

test('rejects invalid UTF-8 rather than replacing malformed source bytes', async (t) => {
  const root = await fixture(t, { 'bad.js': Buffer.from([0xc3, 0x28]), 'bom.js': Buffer.from([0xef, 0xbb, 0xbf, 0x31]) })
  const result = await readSourceCheckInputs({ root, files: ['bad.js', 'bom.js'] })
  assert.equal(result[0].gap.code, 'SOURCE_INVALID_UTF8')
  assert.equal(result[1].source.replace(/^\ufeff/, ''), '1')
})

test('permits hard-linked read-only source files while keeping handle identity checks', async (t) => {
  const root = await fixture(t, { 'original.js': 'export const marker = 1;\n' })
  let linked = false
  try {
    await fs.link(join(root, 'original.js'), join(root, 'alias.js'))
    linked = true
  } catch (error) {
    if (!['EPERM', 'EACCES', 'EXDEV'].includes(error?.code)) throw error
  }
  if (linked) {
    const direct = await readSourceCheckInputs({ root, files: ['alias.js', 'original.js'] })
    assert.deepEqual(direct, [
      { path: 'alias.js', source: 'export const marker = 1;\n' },
      { path: 'original.js', source: 'export const marker = 1;\n' },
    ])
  }
  // Always verify nlink > 1 via mocked stat/lstat so sandbox EPERM on fs.link never skips coverage.
  const multiLinkFs = {
    ...fs,
    lstat: async (path, opts) => {
      const stat = await fs.lstat(path, opts)
      if (path.endsWith('original.js')) stat.nlink = typeof stat.nlink === 'bigint' ? 3n : 3
      return stat
    },
    open: async (path, flags) => {
      const handle = await fs.open(path, flags)
      return {
        stat: async (opts) => {
          const stat = await handle.stat(opts)
          stat.nlink = typeof stat.nlink === 'bigint' ? 3n : 3
          return stat
        },
        read: handle.read.bind(handle),
        close: handle.close.bind(handle),
      }
    },
  }
  const mocked = await readSourceCheckInputs({ root, files: ['original.js'], fileSystem: multiLinkFs })
  assert.deepEqual(mocked, [{ path: 'original.js', source: 'export const marker = 1;\n' }])
})

test('permits ancestor symlinks and intra-root links while refusing symlinks escaping root', async (t) => {
  const outer = await fixture(t, {
    'workspace/real/a.js': 'export const safe = 1;\n',
    'outside/secret.js': 'export const secret = 2;\n',
  })
  const workspaceRoot = join(outer, 'workspace')
  const aliasRoot = join(outer, 'linked-workspace')
  let symlinksCreated = false
  try {
    await fs.symlink(workspaceRoot, aliasRoot, process.platform === 'win32' ? 'junction' : 'dir')
    await fs.symlink(join(workspaceRoot, 'real'), join(workspaceRoot, 'intra'), process.platform === 'win32' ? 'junction' : 'dir')
    await fs.symlink(join(outer, 'outside'), join(workspaceRoot, 'escape'), process.platform === 'win32' ? 'junction' : 'dir')
    symlinksCreated = true
  } catch (error) {
    if (!['EPERM', 'EACCES'].includes(error?.code)) throw error
  }

  if (symlinksCreated) {
    const fromLinkedRoot = await readSourceCheckInputs({ root: aliasRoot, files: ['real/a.js'] })
    assert.deepEqual(fromLinkedRoot, [{ path: 'real/a.js', source: 'export const safe = 1;\n' }])

    const fromIntraLink = await readSourceCheckInputs({ root: workspaceRoot, files: ['intra/a.js'] })
    assert.deepEqual(fromIntraLink, [{ path: 'intra/a.js', source: 'export const safe = 1;\n' }])

    const opened = []
    const escaped = await readSourceCheckInputs({
      root: workspaceRoot,
      files: ['escape/secret.js'],
      fileSystem: {
        ...fs,
        open: async (path, flags) => { opened.push(path); return fs.open(path, flags) },
      },
    })
    assert.equal(escaped[0].gap.code, 'SOURCE_UNREADABLE')
    assert.equal(opened.length, 0)
  }

  // Always exercise ancestor symlink, intra-root symlink, and escaping symlink via mocked fileSystem.
  const canonicalWorkspace = await fs.realpath(workspaceRoot)
  const canonicalRealDir = join(canonicalWorkspace, 'real')
  const canonicalOutsideDir = join(await fs.realpath(outer), 'outside')
  const openedMock = []
  const mockedFs = {
    ...fs,
    realpath: async (path) => {
      if (path === aliasRoot) return canonicalWorkspace
      if (path === join(canonicalWorkspace, 'intra')) return canonicalRealDir
      if (path === join(canonicalWorkspace, 'intra', 'a.js') || path === join(canonicalRealDir, 'a.js')) {
        return join(canonicalRealDir, 'a.js')
      }
      if (path === join(canonicalWorkspace, 'escape')) return canonicalOutsideDir
      if (path === join(canonicalWorkspace, 'escape', 'secret.js')) return join(canonicalOutsideDir, 'secret.js')
      return fs.realpath(path)
    },
    lstat: async (path, opts) => {
      if (path === join(canonicalWorkspace, 'intra') || path === join(canonicalWorkspace, 'escape')) {
        const stat = await fs.lstat(canonicalRealDir, opts)
        stat.isSymbolicLink = () => true
        stat.isDirectory = () => false
        return stat
      }
      return fs.lstat(path, opts)
    },
    open: async (path, flags) => {
      openedMock.push(path)
      return fs.open(path, flags)
    },
  }

  const mockedAncestor = await readSourceCheckInputs({ root: aliasRoot, files: ['real/a.js'], fileSystem: mockedFs })
  assert.deepEqual(mockedAncestor, [{ path: 'real/a.js', source: 'export const safe = 1;\n' }])

  const mockedIntra = await readSourceCheckInputs({ root: workspaceRoot, files: ['intra/a.js'], fileSystem: mockedFs })
  assert.deepEqual(mockedIntra, [{ path: 'intra/a.js', source: 'export const safe = 1;\n' }])

  openedMock.length = 0
  const mockedEscape = await readSourceCheckInputs({ root: workspaceRoot, files: ['escape/secret.js'], fileSystem: mockedFs })
  assert.equal(mockedEscape[0].gap.code, 'SOURCE_UNREADABLE')
  assert.equal(openedMock.length, 0)
})

test('recursively collects supported files in canonical order from dirs and directory file entries', async (t) => {
  const root = await fixture(t, {
    'src/z.ts': 'export const z: number = 1;\n',
    'src/nested/a.mjs': 'export const a = 2;\n',
    'src/nested/b.cjs': 'module.exports = 3;\n',
    'src/readme.md': '# ignored',
    'src/node_modules/pkg/index.js': 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
  })
  const viaDirs = await readSourceCheckInputs({ root, dirs: ['src'] })
  assert.deepEqual(viaDirs.map((item) => item.path), [
    'src/nested/a.mjs',
    'src/nested/b.cjs',
    'src/z.ts',
  ])

  const viaFilesDir = await readSourceCheckInputs({ root, files: ['src'] })
  assert.deepEqual(viaFilesDir, viaDirs)
})

test('refuses a mocked escaping canonical path or remote symlink target without opening', async (t) => {
  const root = await fixture(t, { 'a.js': '1' })
  const outside = resolve(root, '..', 'outside-target.js')
  for (const target of [outside, '\\\\remote\\share\\a.js']) {
    const fileSystem = {
      ...fs,
      realpath: async (path) => path === join(root, 'a.js') ? target : fs.realpath(path),
      open: async () => { throw new Error('unsafe source must not be opened') },
    }
    const [result] = await readSourceCheckInputs({ root, files: ['a.js'], fileSystem })
    assert.equal(result.gap.code, 'SOURCE_UNREADABLE')
  }
})

test('rejects changes before, during, and after reads and closes every opened handle', async (t) => {
  const root = await fixture(t, { 'a.js': 'const x = 1' })
  for (const change of ['before', 'after', 'endpoint', 'growth']) {
    let closed = 0
    let fileStats = 0
    const fileSystem = {
      ...fs,
      lstat: async (path) => {
        const stat = await fs.lstat(path)
        if (path === join(root, 'a.js')) {
          fileStats += 1
          if (change === 'endpoint' && fileStats > 1) stat.ino = 0
        }
        return stat
      },
      open: async (path, flags) => {
        const handle = await fs.open(path, flags)
        let handleStats = 0
        return {
          stat: async () => {
            const stat = await handle.stat()
            handleStats += 1
            if ((change === 'before' && handleStats === 1) || (change === 'after' && handleStats > 1)) stat.mtimeMs += 1
            return stat
          },
          read: async (buffer, offset, length, position) => {
            const result = await handle.read(buffer, offset, length, position)
            if (change === 'growth' && result.bytesRead === 0) { buffer[offset] = 0x20; return { bytesRead: 1, buffer } }
            return result
          },
          close: async () => { closed += 1; return handle.close() },
        }
      },
    }
    const [result] = await readSourceCheckInputs({ root, files: ['a.js'], fileSystem })
    assert.equal(result.gap?.code, 'SOURCE_UNREADABLE', change)
    assert.equal(closed, 1, change)
  }
})
