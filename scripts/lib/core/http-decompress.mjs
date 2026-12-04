import * as zlib from 'node:zlib'

const SUPPORTED_CODINGS = new Set([
  'identity',
  'gzip',
  'x-gzip',
  'deflate',
  'br',
  'zstd',
])

function createDecompressError(code, message, cause) {
  const error = new Error(message, cause ? { cause } : undefined)
  error.code = code
  return error
}

export function parseContentEncodings(headerValue) {
  if (headerValue === undefined || headerValue === null) return []
  const raw = Array.isArray(headerValue) ? headerValue.join(',') : String(headerValue)
  return raw
    .split(',')
    .map((token) => token.trim().toLowerCase())
    .filter((token) => token !== '' && token !== 'identity')
}

function decompressSingleLayer(buffer, coding, maxOutputBytes) {
  const options = { maxOutputLength: maxOutputBytes }
  if (coding === 'gzip' || coding === 'x-gzip') {
    return zlib.gunzipSync(buffer, options)
  }
  if (coding === 'deflate') {
    try {
      return zlib.inflateSync(buffer, options)
    } catch (error) {
      if (error?.code === 'ERR_BUFFER_TOO_LARGE') throw error
      return zlib.inflateRawSync(buffer, options)
    }
  }
  if (coding === 'br') {
    return zlib.brotliDecompressSync(buffer, options)
  }
  if (coding === 'zstd') {
    if (typeof zlib.zstdDecompressSync !== 'function') {
      throw createDecompressError(
        'HTTP_CONTENT_ENCODING_UNSUPPORTED',
        'zstd decompression requires Node.js >=22.15.0',
      )
    }
    return zlib.zstdDecompressSync(buffer, options)
  }
  throw createDecompressError(
    'HTTP_CONTENT_ENCODING_UNSUPPORTED',
    `unsupported HTTP Content-Encoding: ${coding}`,
  )
}

/**
 * Safely decode HTTP response body bytes with strict decompression-bomb limits.
 * When `decodedByRuntime` is true (e.g. browser `fetch()` which transparently
 * decodes `gzip`/`br` while leaving `content-encoding` in `response.headers`),
 * skips redundant decompression and enforces `maxOutputBytes` directly.
 */
export function decodeHttpBody(bodyInput, contentEncodingHeader, {
  maxOutputBytes = 16 * 1024 * 1024,
  decodedByRuntime = false,
} = {}) {
  const raw = Buffer.isBuffer(bodyInput)
    ? bodyInput
    : Array.isArray(bodyInput)
      ? Buffer.concat(bodyInput)
      : Buffer.from(bodyInput ?? '')

  if (decodedByRuntime || raw.byteLength === 0) {
    if (raw.byteLength > maxOutputBytes) {
      throw createDecompressError(
        'HTTP_BODY_LIMIT_EXCEEDED',
        `decoded HTTP response body (${raw.byteLength} bytes) exceeds limit (${maxOutputBytes} bytes)`,
      )
    }
    return raw
  }

  const codings = parseContentEncodings(contentEncodingHeader)
  if (codings.length === 0) {
    if (raw.byteLength > maxOutputBytes) {
      throw createDecompressError(
        'HTTP_BODY_LIMIT_EXCEEDED',
        `HTTP response body (${raw.byteLength} bytes) exceeds limit (${maxOutputBytes} bytes)`,
      )
    }
    return raw
  }

  if (codings.length > 4) {
    throw createDecompressError(
      'HTTP_CONTENT_ENCODING_TOO_DEEP',
      `excessive Content-Encoding layers (${codings.length})`,
    )
  }

  for (const coding of codings) {
    if (!SUPPORTED_CODINGS.has(coding)) {
      throw createDecompressError(
        'HTTP_CONTENT_ENCODING_UNSUPPORTED',
        `unsupported HTTP Content-Encoding: ${coding}`,
      )
    }
  }

  let current = raw
  // Content-Encoding lists codings in the order applied; decode in reverse.
  for (let index = codings.length - 1; index >= 0; index -= 1) {
    try {
      current = decompressSingleLayer(current, codings[index], maxOutputBytes)
    } catch (error) {
      if (error?.code === 'ERR_BUFFER_TOO_LARGE') {
        throw createDecompressError(
          'HTTP_BODY_LIMIT_EXCEEDED',
          `decompressed HTTP response exceeds limit (${maxOutputBytes} bytes)`,
          error,
        )
      }
      if (error?.code?.startsWith('HTTP_')) throw error
      throw createDecompressError(
        'HTTP_CONTENT_DECODE_FAILED',
        `failed to decode ${codings[index]} HTTP response body: ${error.message}`,
        error,
      )
    }
  }

  return current
}
