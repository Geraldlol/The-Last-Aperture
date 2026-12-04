import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import Ajv2020 from 'ajv/dist/2020.js'

let sharedAjv = null
const compiledByPath = new Map()

export function getSharedAjv() {
  if (sharedAjv === null) {
    sharedAjv = new Ajv2020({
      allErrors: true,
      strict: false,
      validateFormats: false,
    })
  }
  return sharedAjv
}

export function compileSchemaFile(schemaPath) {
  const resolved = resolve(schemaPath)
  const cached = compiledByPath.get(resolved)
  if (cached !== undefined) return cached
  const schema = JSON.parse(readFileSync(resolved, 'utf8'))
  const ajv = getSharedAjv()
  const existing = typeof schema.$id === 'string' ? ajv.getSchema(schema.$id) : undefined
  const validator = existing ?? ajv.compile(schema)
  compiledByPath.set(resolved, validator)
  return validator
}

export function normalizeAjvErrors(errors = []) {
  if (!Array.isArray(errors)) return []
  return errors.map((issue) => ({
    instancePath: issue.instancePath || '/',
    schemaPath: issue.schemaPath || '',
    keyword: issue.keyword || 'validation',
    message: issue.message || 'schema validation failed',
  }))
}

export function canonicalSortKeys(value) {
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(canonicalSortKeys)
  const sorted = {}
  for (const key of Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalSortKeys(value[key])
    }
  }
  return sorted
}

export function canonicalJson(value) {
  return JSON.stringify(canonicalSortKeys(value))
}

export function sha256Hex(input) {
  const hash = createHash('sha256')
  hash.update(typeof input === 'string' || Buffer.isBuffer(input) ? input : canonicalJson(input))
  return hash.digest('hex')
}

export function deepFreeze(value) {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) return value
  Object.freeze(value)
  for (const key of Reflect.ownKeys(value)) {
    const child = value[key]
    if (child !== null && typeof child === 'object' && !Object.isFrozen(child)) {
      deepFreeze(child)
    }
  }
  return value
}
