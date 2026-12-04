import * as fs from 'node:fs/promises'
import { constants } from 'node:fs'
import { extname, isAbsolute, join, parse, relative, resolve } from 'node:path'

import { compareCanonicalStrings } from './canonical-order.mjs'
import { assertLocalFilesystemEndpoint } from './filesystem-endpoint.mjs'
import {
  isSourceCheckPathText,
  isSourceCheckRelativeDir,
  isSourceCheckRelativePath,
  SOURCE_CHECK_PATH_MAX_CHARACTERS,
  SOURCE_CHECK_SUPPORTED_EXTENSIONS,
} from './source-check-path.mjs'

export const SOURCE_CHECK_INPUT_LIMITS = Object.freeze({
  max_files: 1000,
  max_path_characters: SOURCE_CHECK_PATH_MAX_CHARACTERS,
  max_file_bytes: 256 * 1024,
  max_total_bytes: 32 * 1024 * 1024,
})

const SUPPORTED_EXTENSIONS = new Set(SOURCE_CHECK_SUPPORTED_EXTENSIONS)
const IGNORED_DIRECTORY_NAMES = new Set(['.git', 'node_modules'])
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
const GAP_MESSAGES = Object.freeze({
  UNSUPPORTED_LANGUAGE: 'Only JavaScript (.js, .mjs, .cjs) and TypeScript (.ts, .mts, .cts) source files are supported',
  SOURCE_UNREADABLE: 'Source is missing, unsafe, inaccessible, or changed while reading',
  SOURCE_TOO_LARGE: 'Source exceeds the per-file byte limit',
  SOURCE_TOTAL_LIMIT: 'Source exceeds the remaining total byte budget',
  SOURCE_INVALID_UTF8: 'Source does not contain valid UTF-8 text',
})

function fixedError(code) {
  const error = new Error(code === 'SOURCE_CHECK_INPUT_INVALID'
    ? 'Invalid source-check input batch'
    : 'Source-check root is not a readable local directory')
  error.code = code
  return error
}

function gap(path, code) {
  return { path, gap: { code, message: GAP_MESSAGES[code] } }
}

function pathIdentityKey(path) {
  return process.platform === 'win32' ? path.toLowerCase() : path
}

function validateInputs(root, files, dirs) {
  try {
    // This must precede resolve, stat, realpath, or open: Windows network and
    // namespace paths can otherwise trigger remote filesystem activity.
    assertLocalFilesystemEndpoint(root)
    if (!isSourceCheckPathText(root) || !isAbsolute(root)
      || (process.platform === 'win32' && !/^[a-z]:[\\/]/iu.test(root))) throw new Error()
    const absolute = resolve(root)
    assertLocalFilesystemEndpoint(absolute)
    const rootParts = relative(parse(absolute).root, absolute).split(/[\\/]/u).filter(Boolean)
    if (rootParts.some((part) => !isSourceCheckRelativePath(part))) throw new Error()

    const hasDirs = dirs !== undefined
    if (hasDirs && !Array.isArray(dirs)) throw new Error()
    const normalizedDirs = hasDirs ? [...dirs] : []
    if (normalizedDirs.length === 0) {
      if (!Array.isArray(files) || files.length < 1) throw new Error()
    } else if (files !== undefined && !Array.isArray(files)) {
      throw new Error()
    }
    const normalizedFiles = files === undefined ? [] : [...files]
    if (
      normalizedFiles.length + normalizedDirs.length < 1
      || normalizedFiles.length + normalizedDirs.length > SOURCE_CHECK_INPUT_LIMITS.max_files
    ) {
      throw new Error()
    }

    const seenFiles = new Set()
    for (const path of normalizedFiles) {
      assertLocalFilesystemEndpoint(path)
      if (!isSourceCheckRelativePath(path)) throw new Error()
      const key = pathIdentityKey(path)
      if (seenFiles.has(key)) throw new Error()
      seenFiles.add(key)
    }

    const seenDirs = new Set()
    for (const dir of normalizedDirs) {
      assertLocalFilesystemEndpoint(dir)
      if (!isSourceCheckRelativeDir(dir)) throw new Error()
      const key = pathIdentityKey(dir)
      if (seenDirs.has(key)) throw new Error()
      seenDirs.add(key)
    }

    return { root: absolute, files: normalizedFiles, dirs: normalizedDirs }
  } catch {
    throw fixedError('SOURCE_CHECK_INPUT_INVALID')
  }
}

function equalPath(left, right) {
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right
}

function sameFile(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size
    && left.mtimeMs === right.mtimeMs && left.ctimeMs === right.ctimeMs
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs
    && left.nlink === right.nlink
}

function regularFile(metadata) {
  return metadata.isFile() && !metadata.isSymbolicLink()
    && (typeof metadata.nlink === 'bigint' ? metadata.nlink >= 1n : metadata.nlink >= 1)
    && (typeof metadata.size === 'bigint'
      ? metadata.size >= 0n && metadata.size <= BigInt(Number.MAX_SAFE_INTEGER)
      : Number.isSafeInteger(metadata.size) && metadata.size >= 0)
}

function isContainedOrEqual(root, candidate) {
  const inside = relative(root, candidate)
  if (inside === '') return true
  return inside !== '..'
    && !inside.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`)
    && !isAbsolute(inside)
}

function assertStrictlyContained(root, candidate) {
  const inside = relative(root, candidate)
  if (
    inside === ''
    || inside === '..'
    || inside.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`)
    || isAbsolute(inside)
  ) {
    throw new Error()
  }
}

async function resolveRootEndpoint(root, fileSystem) {
  const canonical = await fileSystem.realpath(root)
  assertLocalFilesystemEndpoint(canonical)
  const metadata = await fileSystem.lstat(canonical, { bigint: true })
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) throw new Error()
  return { canonicalRoot: canonical, rootMetadata: metadata }
}

async function assertNoEscapingSymlinkComponents(canonicalRoot, relPath, fileSystem) {
  if (relPath === '.') return canonicalRoot
  let current = canonicalRoot
  for (const segment of relPath.split('/')) {
    current = join(current, segment)
    const metadata = await fileSystem.lstat(current, { bigint: true })
    if (metadata.isSymbolicLink()) {
      const resolvedTarget = await fileSystem.realpath(current)
      assertLocalFilesystemEndpoint(resolvedTarget)
      if (!isContainedOrEqual(canonicalRoot, resolvedTarget)) throw new Error()
      current = resolvedTarget
    }
  }
  const canonicalTarget = await fileSystem.realpath(current)
  assertLocalFilesystemEndpoint(canonicalTarget)
  assertStrictlyContained(canonicalRoot, canonicalTarget)
  return canonicalTarget
}

async function collectDirectoryFiles(relDir, canonicalRoot, fileSystem) {
  const startCanonical = relDir === '.'
    ? canonicalRoot
    : await assertNoEscapingSymlinkComponents(canonicalRoot, relDir, fileSystem)
  const startStat = await fileSystem.lstat(startCanonical, { bigint: true })
  if (!startStat.isDirectory() || startStat.isSymbolicLink()) throw new Error()

  const collected = []
  const visitedDirs = new Set([`${String(startStat.dev)}:${String(startStat.ino)}`])

  const walk = async (dirCanonical, relPrefix) => {
    const rawEntries = await fileSystem.readdir(dirCanonical, { withFileTypes: true })
    const entries = [...rawEntries].sort((left, right) =>
      compareCanonicalStrings(left.name, right.name))
    for (const entry of entries) {
      const name = entry.name
      if (!isSourceCheckRelativePath(name)) continue
      const childRel = relPrefix === '.' ? name : `${relPrefix}/${name}`
      if (!isSourceCheckRelativePath(childRel)) continue
      const childPath = join(dirCanonical, name)
      const childStat = await fileSystem.lstat(childPath, { bigint: true })
      if (childStat.isSymbolicLink()) {
        const resolvedChild = await fileSystem.realpath(childPath)
        assertLocalFilesystemEndpoint(resolvedChild)
        if (!isContainedOrEqual(canonicalRoot, resolvedChild)) {
          collected.push({ path: childRel, unreadable: true })
          continue
        }
        const targetStat = await fileSystem.lstat(resolvedChild, { bigint: true })
        if (targetStat.isDirectory()) {
          if (IGNORED_DIRECTORY_NAMES.has(name)) continue
          const dirKey = `${String(targetStat.dev)}:${String(targetStat.ino)}`
          if (visitedDirs.has(dirKey)) continue
          visitedDirs.add(dirKey)
          await walk(resolvedChild, childRel)
        } else if (regularFile(targetStat) && SUPPORTED_EXTENSIONS.has(extname(name).toLowerCase())) {
          collected.push({ path: childRel, unreadable: false })
        }
        continue
      }
      if (childStat.isDirectory()) {
        if (IGNORED_DIRECTORY_NAMES.has(name)) continue
        const dirKey = `${String(childStat.dev)}:${String(childStat.ino)}`
        if (visitedDirs.has(dirKey)) continue
        visitedDirs.add(dirKey)
        await walk(childPath, childRel)
        continue
      }
      if (regularFile(childStat) && SUPPORTED_EXTENSIONS.has(extname(name).toLowerCase())) {
        collected.push({ path: childRel, unreadable: false })
      }
      if (collected.length > SOURCE_CHECK_INPUT_LIMITS.max_files) {
        throw fixedError('SOURCE_CHECK_INPUT_INVALID')
      }
    }
  }

  await walk(startCanonical, relDir)
  collected.sort((left, right) => compareCanonicalStrings(left.path, right.path))
  return collected
}

async function readOne(path, canonicalRoot, rootMetadata, fileSystem, budget) {
  let handle
  try {
    const requestedAbsolute = resolve(canonicalRoot, ...path.split('/'))
    assertStrictlyContained(canonicalRoot, requestedAbsolute)
    const canonicalTarget = await assertNoEscapingSymlinkComponents(canonicalRoot, path, fileSystem)
    const metadata = await fileSystem.lstat(canonicalTarget, { bigint: true })
    if (!regularFile(metadata)) throw new Error()
    const size = Number(metadata.size)
    if (size > SOURCE_CHECK_INPUT_LIMITS.max_file_bytes) return gap(path, 'SOURCE_TOO_LARGE')
    if (size > budget.remaining) return gap(path, 'SOURCE_TOTAL_LIMIT')
    // Charge attempted reads too: invalid UTF-8 and changing inputs must not
    // bypass the batch's bounded consumption budget.
    budget.remaining -= size
    handle = await fileSystem.open(canonicalTarget, OPEN_FLAGS)
    const before = await handle.stat({ bigint: true })
    if (!regularFile(before) || !sameFile(metadata, before)) throw new Error()
    const buffer = Buffer.alloc(size + 1)
    let offset = 0
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset)
      if (!Number.isSafeInteger(bytesRead) || bytesRead < 0 || bytesRead > buffer.length - offset) throw new Error()
      if (bytesRead === 0) break
      offset += bytesRead
    }
    const after = await handle.stat({ bigint: true })
    const endpointAfter = await fileSystem.lstat(canonicalTarget, { bigint: true })
    const canonicalAfter = await assertNoEscapingSymlinkComponents(canonicalRoot, path, fileSystem)
    const rootAfter = await resolveRootEndpoint(canonicalRoot, fileSystem)
    if (
      offset !== size
      || !regularFile(after)
      || !sameFile(before, after)
      || !sameFile(before, endpointAfter)
      || !equalPath(canonicalAfter, canonicalTarget)
      || rootAfter.rootMetadata.dev !== rootMetadata.dev
      || rootAfter.rootMetadata.ino !== rootMetadata.ino
    ) {
      throw new Error()
    }
    let source
    try {
      // Preserve a leading BOM so re-encoding valid input preserves its bytes.
      source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer.subarray(0, offset))
    } catch {
      return gap(path, 'SOURCE_INVALID_UTF8')
    }
    return { path, source }
  } catch {
    return gap(path, 'SOURCE_UNREADABLE')
  } finally {
    if (handle) {
      try { await handle.close() } catch { /* Closing must not disclose filesystem error text. */ }
    }
  }
}

/**
 * Read operator-scoped local source files and directories passively; never
 * import targets, interpret target configuration, or perform network requests.
 * Symlinks inside `--root` that escape `--root` or resolve to remote endpoints
 * are rejected before opening.
 */
export async function readSourceCheckInputs({ root, files, dirs, fileSystem = fs } = {}) {
  const validated = validateInputs(root, files, dirs)
  let resolvedRoot
  try {
    resolvedRoot = await resolveRootEndpoint(validated.root, fileSystem)
  } catch {
    throw fixedError('SOURCE_CHECK_ROOT_UNREADABLE')
  }
  const { canonicalRoot, rootMetadata } = resolvedRoot

  const plan = []
  const seenExpanded = new Set()
  const addPlanned = (entry) => {
    const key = pathIdentityKey(entry.path)
    if (seenExpanded.has(key)) return
    seenExpanded.add(key)
    plan.push(entry)
    if (plan.length > SOURCE_CHECK_INPUT_LIMITS.max_files) {
      throw fixedError('SOURCE_CHECK_INPUT_INVALID')
    }
  }

  for (const path of validated.files) {
    const extension = extname(path).toLowerCase()
    if (extension !== '' && !SUPPORTED_EXTENSIONS.has(extension)) {
      addPlanned({ path, kind: 'unsupported' })
      continue
    }
    if (typeof fileSystem.readdir === 'function') {
      let directoryItems = null
      let isDirectory = false
      try {
        const target = await assertNoEscapingSymlinkComponents(canonicalRoot, path, fileSystem)
        const stat = await fileSystem.lstat(target, { bigint: true })
        if (stat.isDirectory() && !stat.isSymbolicLink()) {
          isDirectory = true
          directoryItems = await collectDirectoryFiles(path, canonicalRoot, fileSystem)
        }
      } catch (error) {
        if (error?.code === 'SOURCE_CHECK_INPUT_INVALID') throw error
        if (extension === '') {
          // Non-existent extensionless path vs broken/escaping symlink directory:
          // check if path exists via lstat on direct child to distinguish missing extensionless file from unreadable link.
          try {
            const directStat = await fileSystem.lstat(resolve(canonicalRoot, ...path.split('/')), { bigint: true })
            if (directStat.isSymbolicLink() || directStat.isDirectory()) {
              addPlanned({ path, kind: 'unreadable' })
              continue
            }
          } catch {
            // Missing extensionless file falls through to unsupported language.
          }
          addPlanned({ path, kind: 'unsupported' })
          continue
        }
      }
      if (isDirectory) {
        if (!directoryItems || directoryItems.length === 0) {
          addPlanned({ path, kind: 'unreadable' })
        } else {
          for (const item of directoryItems) {
            addPlanned({ path: item.path, kind: item.unreadable ? 'unreadable' : 'file' })
          }
        }
        continue
      }
    }
    if (!SUPPORTED_EXTENSIONS.has(extension)) {
      addPlanned({ path, kind: 'unsupported' })
    } else {
      addPlanned({ path, kind: 'file' })
    }
  }

  for (const relDir of validated.dirs) {
    let directoryItems
    try {
      directoryItems = await collectDirectoryFiles(relDir, canonicalRoot, fileSystem)
    } catch (error) {
      if (error?.code === 'SOURCE_CHECK_INPUT_INVALID') throw error
      addPlanned({ path: relDir === '.' ? 'root' : relDir, kind: 'unreadable' })
      continue
    }
    for (const item of directoryItems) {
      addPlanned({ path: item.path, kind: item.unreadable ? 'unreadable' : 'file' })
    }
  }

  const budget = { remaining: SOURCE_CHECK_INPUT_LIMITS.max_total_bytes }
  const results = []
  for (const item of plan) {
    if (item.kind === 'unsupported') results.push(gap(item.path, 'UNSUPPORTED_LANGUAGE'))
    else if (item.kind === 'unreadable') results.push(gap(item.path, 'SOURCE_UNREADABLE'))
    else results.push(await readOne(item.path, canonicalRoot, rootMetadata, fileSystem, budget))
  }
  return results
}
