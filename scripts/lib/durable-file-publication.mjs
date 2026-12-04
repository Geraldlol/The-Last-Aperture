import { constants as fsConstants } from 'node:fs'
import {
  copyFile,
  link,
  open,
  rename,
  unlink,
} from 'node:fs/promises'
import {
  dirname,
  resolve,
} from 'node:path'

function publicationError(code, message, options = {}) {
  const error = new Error(message, options.cause ? { cause: options.cause } : undefined)
  error.name = 'DurableFilePublicationError'
  error.code = code
  if (options.win32Error !== undefined) error.win32_error = options.win32Error
  return error
}

async function nativeWin32Move(source, destination, replace) {
  const resolvedSource = resolve(source)
  const resolvedDestination = resolve(destination)
  if (replace) {
    // libuv uv_fs_rename on Win32 invokes MoveFileExW with MOVEFILE_REPLACE_EXISTING
    // without spawning a PowerShell + C# child worker.
    await rename(resolvedSource, resolvedDestination)
    return
  }

  // Create-only move: try atomic hard-link first when permitted, falling back
  // to atomic COPYFILE_EXCL (`CopyFileExW` with `COPY_FILE_FAIL_IF_EXISTS`) + fsync + unlink
  // when hard links are restricted (e.g. sandboxed temp volumes).
  try {
    await link(resolvedSource, resolvedDestination)
    await unlink(resolvedSource).catch(() => {})
    return
  } catch (linkError) {
    if (linkError?.code === 'EEXIST') {
      throw publicationError('EEXIST', `destination already exists: ${resolvedDestination}`, { cause: linkError })
    }
    if (linkError?.code === 'ENOENT') {
      throw publicationError('ENOENT', `source does not exist: ${resolvedSource}`, { cause: linkError })
    }
    if (linkError?.code !== 'EPERM' && linkError?.code !== 'EACCES' && linkError?.code !== 'EXDEV' && linkError?.code !== 'ENOSYS') {
      throw linkError
    }
  }

  try {
    await copyFile(resolvedSource, resolvedDestination, fsConstants.COPYFILE_EXCL)
  } catch (copyError) {
    if (copyError?.code === 'EEXIST') {
      throw publicationError('EEXIST', `destination already exists: ${resolvedDestination}`, { cause: copyError })
    }
    throw copyError
  }

  const handle = await open(resolvedDestination, fsConstants.O_RDONLY)
  try {
    await handle.sync().catch(() => {})
  } finally {
    await handle.close()
  }
  await unlink(resolvedSource).catch(() => {})
}

export async function syncDirectoryDurably(path) {
  if (process.platform === 'win32') {
    throw publicationError(
      'DIRECTORY_FSYNC_UNSUPPORTED',
      'Node cannot open a Win32 directory with the handle semantics required for durable fsync',
    )
  }
  const handle = await open(path, fsConstants.O_RDONLY)
  try {
    await handle.sync()
  } finally {
    await handle.close()
  }
}

export async function replaceFileDurably(source, destination, options = {}) {
  const platform = options.platform ?? process.platform
  if (platform === 'win32') {
    const moveImpl = options.win32MoveImpl ?? nativeWin32Move
    await moveImpl(source, destination, true)
    return
  }
  await rename(source, destination)
  await (options.directorySyncImpl ?? syncDirectoryDurably)(dirname(resolve(destination)))
}

export async function publishFileCreateOnlyDurably(source, destination, options = {}) {
  const platform = options.platform ?? process.platform
  if (platform === 'win32') {
    const moveImpl = options.win32MoveImpl ?? nativeWin32Move
    await moveImpl(source, destination, false)
    await options.afterVisible?.()
    return
  }
  try {
    await link(source, destination)
  } catch (linkError) {
    if (linkError?.code !== 'EPERM' && linkError?.code !== 'EACCES' && linkError?.code !== 'EXDEV' && linkError?.code !== 'ENOSYS') {
      throw linkError
    }
    await copyFile(source, destination, fsConstants.COPYFILE_EXCL)
  }
  await options.afterVisible?.()
  const syncImpl = options.directorySyncImpl ?? syncDirectoryDurably
  await syncImpl(dirname(resolve(destination)))
  await unlink(source)
  await syncImpl(dirname(resolve(destination)))
}

export async function syncRecoverableDirectoryChange(path) {
  if (process.platform === 'win32') return
  await syncDirectoryDurably(path)
}
