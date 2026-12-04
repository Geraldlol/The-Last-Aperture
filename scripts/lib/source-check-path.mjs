// Shared lexical policy only. No filesystem access or host-specific resolution.
export const SOURCE_CHECK_PATH_MAX_CHARACTERS = 4096
export const SOURCE_CHECK_JAVASCRIPT_EXTENSIONS = Object.freeze(['.js', '.mjs', '.cjs'])
export const SOURCE_CHECK_TYPESCRIPT_EXTENSIONS = Object.freeze(['.ts', '.mts', '.cts'])
export const SOURCE_CHECK_SUPPORTED_EXTENSIONS = Object.freeze([
  ...SOURCE_CHECK_JAVASCRIPT_EXTENSIONS,
  ...SOURCE_CHECK_TYPESCRIPT_EXTENSIONS,
])

const JS_EXTENSION_SET = new Set(SOURCE_CHECK_JAVASCRIPT_EXTENSIONS)
const SUPPORTED_EXTENSION_SET = new Set(SOURCE_CHECK_SUPPORTED_EXTENSIONS)

const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u
const RESERVED_DEVICE = /^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(?:\.|$)/iu

export function isSourceCheckPathText(value) {
  return typeof value === 'string' && value.length > 0
    && value.length <= SOURCE_CHECK_PATH_MAX_CHARACTERS && !UNSAFE_TEXT.test(value)
}

export function isSourceCheckRelativePath(value) {
  return isSourceCheckPathText(value) && value.split('/').every((segment) =>
    segment !== '' && segment !== '.' && segment !== '..'
    && !/[<>:"|?*\\]/u.test(segment) && !/[. ]$/u.test(segment)
    && !RESERVED_DEVICE.test(segment))
}

export function isSourceCheckRelativeDir(value) {
  return value === '.' || isSourceCheckRelativePath(value)
}

export function sourceCheckExtension(value) {
  if (typeof value !== 'string') return ''
  const slash = value.lastIndexOf('/')
  const base = slash >= 0 ? value.slice(slash + 1) : value
  const dot = base.lastIndexOf('.')
  return dot > 0 ? base.slice(dot).toLowerCase() : ''
}

export function isSupportedSourceCheckPath(value, { allowTypeScript = true } = {}) {
  if (!isSourceCheckRelativePath(value)) return false
  const extension = sourceCheckExtension(value)
  return allowTypeScript
    ? SUPPORTED_EXTENSION_SET.has(extension)
    : JS_EXTENSION_SET.has(extension)
}
