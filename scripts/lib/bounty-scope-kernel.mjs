import { canonicalizeCandidate } from './bounty-target.mjs'

export const SCOPE_ALLOW = 'ALLOW'
export const SCOPE_DENY = 'DENY'

const DEFAULT_PORTS = [80, 443]

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata',
])

function deny(reason, ruleId = 'none') {
  return { decision: SCOPE_DENY, rule_id: ruleId, reason }
}

function allow(ruleId) {
  return { decision: SCOPE_ALLOW, rule_id: ruleId, reason: 'allow-rule-matched' }
}

function ipv4Octets(host) {
  if (typeof host !== 'string') return null
  const parts = host.split('.')
  if (parts.length !== 4) return null
  if (parts.some((part) => !/^\d{1,3}$/.test(part))) return null
  const octets = parts.map((part) => Number.parseInt(part, 10))
  return octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)
    ? null
    : octets
}

function isPrivateIpv4Octets(octets) {
  if (octets === null) return true
  const [a, b, c, d] = octets
  if (METADATA_HOSTS.has(`${a}.${b}.${c}.${d}`)) return true
  if (a === 10 || a === 127 || a === 0) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 169 && b === 254) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  return false
}

function parseIpv6Words(rawHost) {
  if (typeof rawHost !== 'string' || rawHost.length === 0 || rawHost.includes('%')) return null
  let normalized = rawHost.startsWith('[') && rawHost.endsWith(']')
    ? rawHost.slice(1, -1).toLowerCase()
    : rawHost.toLowerCase()
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':')
    if (lastColon === -1) return null
    const tailOctets = ipv4Octets(normalized.slice(lastColon + 1))
    if (tailOctets === null) return null
    const high = ((tailOctets[0] << 8) | tailOctets[1]).toString(16)
    const low = ((tailOctets[2] << 8) | tailOctets[3]).toString(16)
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`
  }
  let groups
  if (normalized.includes('::')) {
    const halves = normalized.split('::')
    if (halves.length !== 2) return null
    const left = halves[0] === '' ? [] : halves[0].split(':')
    const right = halves[1] === '' ? [] : halves[1].split(':')
    if (left.length + right.length >= 8) return null
    const missing = 8 - left.length - right.length
    groups = [...left, ...Array(missing).fill('0'), ...right]
  } else {
    groups = normalized.split(':')
    if (groups.length !== 8) return null
  }
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null
  return groups.map((group) => Number.parseInt(group, 16))
}

function isPrivateIpv6(host) {
  if (
    host === '::1'
    || host === '::'
    || host.startsWith('fe80:')
    || host.startsWith('fc')
    || host.startsWith('fd')
  ) {
    return true
  }
  const words = parseIpv6Words(host)
  if (words === null) return true
  const [w0, w1, w2, w3, w4, w5, w6, w7] = words
  const firstSixZero = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0
  if (firstSixZero && w6 === 0 && (w7 === 0 || w7 === 1)) return true
  if ((w0 & 0xffc0) === 0xfe80) return true
  if ((w0 & 0xfe00) === 0xfc00) return true
  if (w0 === 0x0064 && w1 === 0xff9b && w2 === 0x0001) return true
  const embeddedIpv4 = [w6 >> 8, w6 & 0xff, w7 >> 8, w7 & 0xff]
  // IPv4-mapped ::ffff:0:0/96
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0xffff) {
    return isPrivateIpv4Octets(embeddedIpv4)
  }
  // IPv4-compatible ::/96
  if (firstSixZero) {
    return isPrivateIpv4Octets(embeddedIpv4)
  }
  // SIIT IPv4-translated ::ffff:0:0:0/96
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0xffff && w5 === 0) {
    return isPrivateIpv4Octets(embeddedIpv4)
  }
  // RFC 6052 Well-Known NAT64 64:ff9b::/96
  if (w0 === 0x0064 && w1 === 0xff9b && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0) {
    return isPrivateIpv4Octets(embeddedIpv4)
  }
  // 6to4 2002::/16
  if (w0 === 0x2002) {
    return isPrivateIpv4Octets([w1 >> 8, w1 & 0xff, w2 >> 8, w2 & 0xff])
  }
  return false
}

export function isPrivateTarget(target) {
  if (METADATA_HOSTS.has(target.host)) return true
  if (target.hostKind === 'domain') return target.host === 'localhost'
  if (target.hostKind === 'ipv6') {
    return isPrivateIpv6(target.host)
  }
  return isPrivateIpv4Octets(ipv4Octets(target.host))
}

function hostMatches(rule, target) {
  const ruleHost = rule.host
  if (typeof ruleHost !== 'string') {
    throw new TypeError('rule host must be a string')
  }
  if (rule.host_kind === 'ip') {
    if (target.hostKind === 'domain') return false
    if (target.host === ruleHost) return true
    if (target.hostKind === 'ipv6') {
      const left = parseIpv6Words(target.host)
      const right = parseIpv6Words(ruleHost)
      return left !== null && right !== null && left.every((word, idx) => word === right[idx])
    }
    return false
  }
  if (target.hostKind !== 'domain') return false
  if (rule.host_kind === 'exact') return target.host === ruleHost
  if (rule.host_kind === 'wildcard') {
    return target.host !== ruleHost && target.host.endsWith(`.${ruleHost}`)
  }
  return false
}

function portMatches(rule, target) {
  const ports = Array.isArray(rule.ports) ? rule.ports : DEFAULT_PORTS
  return ports.includes(target.port)
}

function pathMatches(rule, target) {
  if (typeof rule.path_prefix !== 'string' || rule.path_prefix.length === 0) return true
  const prefix = rule.path_prefix.endsWith('/')
    ? rule.path_prefix.slice(0, -1)
    : rule.path_prefix
  if (target.path === prefix) return true
  return target.path.startsWith(`${prefix}/`)
}

function ruleMatches(rule, target) {
  if (rule === null || typeof rule !== 'object') return false
  return hostMatches(rule, target) && portMatches(rule, target) && pathMatches(rule, target)
}

function ruleId(rule) {
  return typeof rule?.rule_id === 'string' ? rule.rule_id : 'unnamed-rule'
}

export function decideScope(sealedScope, rawCandidate) {
  try {
    const rules = sealedScope?.scope_rules
    if (rules === null || typeof rules !== 'object') {
      return deny('sealed-scope-not-usable')
    }
    if (!Array.isArray(rules.allow) || !Array.isArray(rules.deny)) {
      return deny('sealed-scope-not-usable')
    }
    const canonical = canonicalizeCandidate(rawCandidate)
    if (!canonical.ok) return deny(canonical.reason)
    const target = canonical.target

    for (const rule of rules.deny) {
      if (ruleMatches(rule, target)) return deny('explicit-deny-rule', ruleId(rule))
    }
    if (isPrivateTarget(target) && rules.private_targets_sealed !== true) {
      return deny('private-target-not-sealed')
    }
    for (const rule of rules.allow) {
      if (ruleMatches(rule, target)) return allow(ruleId(rule))
    }
    return deny('candidate-unlisted')
  } catch {
    return deny('kernel-error')
  }
}
