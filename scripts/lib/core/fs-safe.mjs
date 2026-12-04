import { constants as fsConstants } from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { randomUUID } from 'node:crypto'

import { assertLocalFilesystemEndpoint } from '../filesystem-endpoint.mjs'

const DEFAULT_NON_PATH_VALUE_FLAGS = new Set([
  '--reason',
  '--statement',
  '--authorized-by',
  '--authorization-reference',
  '--user-agent',
  '--header',
  '--origin',
  '--path-prefix',
  '--path-literal',
  '--query',
  '--id',
  '--action-id',
  '--assessment-sha256',
  '--manifest-sha256',
  '--trusted-ledger-head-sha256',
  '--trusted-ledger-record-count',
  '--candidate',
  '--disposition',
  '--status',
  '--reachable-from',
  '--merged-into',
  '--disproof-basis',
  '--profile',
  '--method',
  '--json-shape-key',
  '--oob-server-host',
  '--severity',
  '--title',
])

/**
 * Validate CLI arguments for remote UNC/device paths while skipping known
 * free-text flag values (so `--reason "// operator note"` does not false-positive).
 */
export function assertSafeCliArguments(argv, extraNonPathFlags = []) {
  const nonPathFlags = new Set([...DEFAULT_NON_PATH_VALUE_FLAGS, ...extraNonPathFlags])
  let skipNext = false
  for (const token of argv) {
    if (skipNext) {
      skipNext = false
      continue
    }
    if (typeof token !== 'string') continue
    if (token === '--') break
    if (token.startsWith('--')) {
      const eq = token.indexOf('=')
      if (eq >= 0) {
        const flag = token.slice(0, eq)
        const value = token.slice(eq + 1)
        if (!nonPathFlags.has(flag)) {
          assertLocalFilesystemEndpoint(value, `command-line option ${flag}`)
        }
        continue
      }
      if (nonPathFlags.has(token)) {
        skipNext = true
      }
      continue
    }
    assertLocalFilesystemEndpoint(token, 'command-line argument')
  }
}

export function normalizeLocalAbsolutePath(value, label = 'filesystem path') {
  assertLocalFilesystemEndpoint(value, label)
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096 || /[\x00-\x1f\x7f]/.test(value) || !isAbsolute(value)) {
    const error = new Error(`${label} must be a valid absolute local path`)
    error.code = 'INVALID_LOCAL_PATH'
    throw error
  }
  if (process.platform === 'win32' && /:/.test(value.slice(2))) {
    const error = new Error(`${label} cannot reference NTFS alternate data streams`)
    error.code = 'ADS_NOT_SUPPORTED'
    throw error
  }
  return resolve(value)
}

/**
 * Resolve a containment boundary root once via `realpath`, tolerating standard
 * OS symlinks/junctions above the root (e.g., macOS `/var` -> `/private/var`,
 * Homebrew, Scoop, Winget, Nix store, OneDrive, pnpm).
 */
export async function resolveContainmentRoot(rootPath, fileSystem = fsPromises) {
  const normalized = normalizeLocalAbsolutePath(rootPath, 'containment root')
  const canonical = await fileSystem.realpath(normalized)
  assertLocalFilesystemEndpoint(canonical, 'canonical containment root')
  const metadata = await fileSystem.stat(canonical)
  if (!metadata.isDirectory()) {
    const error = new Error('containment root is not a directory')
    error.code = 'ENOTDIR'
    throw error
  }
  return canonical
}

function isWithinRoot(rootCanonical, candidatePath) {
  const rel = relative(rootCanonical, candidatePath)
  if (rel === '') return true
  const lowerRel = process.platform === 'win32' ? rel.toLowerCase() : rel
  if (lowerRel === '..' || lowerRel.startsWith(`..${sep}`) || lowerRel.startsWith('../') || isAbsolute(rel)) {
    return false
  }
  return true
}

/**
 * Verify that `targetPath` stays inside `rootPath` without traversing symlinks
 * *inside* the containment boundary. Hard links (`nlink > 1`) are allowed by
 * default for read-only files/assets (`pnpm`, `WinSxS`, `Nix`), and restricted
 * (`allowHardLinks: false`) only for mutable controller state files.
 */
export async function assertBoundaryEndpoint(rootPath, targetPath, {
  fileSystem = fsPromises,
  kind = 'file',
  allowHardLinks = true,
  allowBoundarySymlinks = false,
} = {}) {
  const canonicalRoot = await resolveContainmentRoot(rootPath, fileSystem)
  const resolvedTarget = isAbsolute(targetPath)
    ? normalizeLocalAbsolutePath(targetPath)
    : resolve(canonicalRoot, targetPath)

  // Map target into canonicalRoot if rootPath itself had OS-level ancestor symlinks
  const normalizedInputRoot = normalizeLocalAbsolutePath(rootPath)
  let mappedTarget = resolvedTarget
  const relFromInput = relative(normalizedInputRoot, resolvedTarget)
  if (relFromInput !== '' && !relFromInput.startsWith('..') && !isAbsolute(relFromInput)) {
    mappedTarget = resolve(canonicalRoot, relFromInput)
  }

  if (!isWithinRoot(canonicalRoot, mappedTarget)) {
    const error = new Error('path escapes containment boundary')
    error.code = 'BOUNDARY_ESCAPE'
    throw error
  }

  const relParts = relative(canonicalRoot, mappedTarget).split(/[\\/]/).filter(Boolean)
  let current = canonicalRoot
  let metadata = await fileSystem.lstat(current)
  for (let i = 0; i < relParts.length; i += 1) {
    current = join(current, relParts[i])
    metadata = await fileSystem.lstat(current)
    if (metadata.isSymbolicLink()) {
      if (!allowBoundarySymlinks) {
        const error = new Error('symbolic link inside containment boundary is refused')
        error.code = 'SYMLINK_REFUSED'
        throw error
      }
      const realTarget = await fileSystem.realpath(current)
      assertLocalFilesystemEndpoint(realTarget, 'resolved symbolic link')
      metadata = await fileSystem.stat(realTarget)
      current = realTarget
    }
    if (i < relParts.length - 1 && !metadata.isDirectory()) {
      const error = new Error('intermediate path segment is not a directory')
      error.code = 'ENOTDIR'
      throw error
    }
  }

  if (kind === 'directory' && !metadata.isDirectory()) {
    const error = new Error('endpoint is not a directory')
    error.code = 'ENOTDIR'
    throw error
  }
  if (kind === 'file' && !metadata.isFile()) {
    const error = new Error('endpoint is not a regular file')
    error.code = 'EINVAL'
    throw error
  }
  if (kind === 'file' && !allowHardLinks && metadata.nlink !== 1 && metadata.nlink !== 1n) {
    const error = new Error('mutable state endpoint must not have multiple hard links')
    error.code = 'HARDLINK_REFUSED'
    throw error
  }

  return { root: canonicalRoot, path: current, metadata }
}

/**
 * Inspect an installed host executable or read-only tool asset safely.
 * Tolerates OS symlinks (Homebrew, Scoop, Winget, `/usr/bin`) and component-store
 * hard links (`WinSxS`, `Nix`, `pnpm`) while requiring a non-empty local regular file.
 */
export async function inspectReadOnlyEndpoint(endpointPath, {
  fileSystem = fsPromises,
  kind = 'file',
  requireExecutable = false,
  platform = process.platform,
} = {}) {
  const normalized = normalizeLocalAbsolutePath(endpointPath, 'local endpoint')
  const canonical = await fileSystem.realpath(normalized)
  assertLocalFilesystemEndpoint(canonical, 'resolved local endpoint')
  const metadata = await fileSystem.stat(canonical)
  if (kind === 'directory') {
    if (!metadata.isDirectory()) throw new Error('endpoint is not a directory')
    return { path: canonical, metadata }
  }
  if (!metadata.isFile()) throw new Error('endpoint is not a regular file')
  if (metadata.size === 0 || metadata.size === 0n) {
    throw new Error('endpoint is an empty file')
  }
  if (requireExecutable && platform !== 'win32') {
    await fileSystem.access(canonical, fsConstants.X_OK)
  }
  return { path: canonical, metadata }
}

/**
 * Native fast durable atomic write without spawning PowerShell/C#.
 */
export async function writeAtomicFile(destinationPath, contents, {
  mode = 0o600,
  encoding = 'utf8',
  createOnly = false,
  fileSystem = fsPromises,
} = {}) {
  const dest = normalizeLocalAbsolutePath(destinationPath, 'destination file')
  const dir = dirname(dest)
  const tempPath = join(dir, `.tmp-${process.pid}-${randomUUID()}`)
  const buffer = Buffer.isBuffer(contents) ? contents : Buffer.from(String(contents), encoding)

  if (createOnly) {
    const handle = await fileSystem.open(dest, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, mode)
    try {
      await handle.writeFile(buffer)
      await handle.sync()
    } finally {
      await handle.close()
    }
    return dest
  }

  let handle
  try {
    handle = await fileSystem.open(tempPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, mode)
    await handle.writeFile(buffer)
    await handle.sync()
    await handle.close()
    handle = null
    await fileSystem.rename(tempPath, dest)
    return dest
  } catch (error) {
    if (handle) {
      await handle.close().catch(() => {})
    }
    await fileSystem.unlink(tempPath).catch(() => {})
    throw error
  }
}
