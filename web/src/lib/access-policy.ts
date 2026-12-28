import type {
  HttpRoutePolicy,
  RestrictedPolicy,
  SqlReadPolicy,
  SqlTableAccess,
  SshAccessPolicy,
} from './api'

export const queryLimits = {
  rows: { min: 1, max: 1000, label: 'Maximum rows' },
  response_bytes: { min: 1024, max: 8388608, label: 'Result size (bytes)' },
  timeout_ms: { min: 1000, max: 10000, label: 'Timeout (ms)' },
}
export const redisCommands = [
  'GET',
  'MGET',
  'TYPE',
  'EXISTS',
  'HGET',
  'HMGET',
  'HGETALL',
  'HEXISTS',
  'HLEN',
  'TTL',
  'PTTL',
  'STRLEN',
  'LLEN',
  'SCARD',
  'ZCARD',
]
export const routeMethods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']
export const sshExecOptions = {
  fixed: 'Fixed commands',
  controlled: 'Controlled shell',
  disabled: 'No exec',
  any: 'Any command',
}
export const shellGroups = {
  identity: ['Account identity', 'id, whoami, groups'],
  system: ['System information', 'uptime, uname, hostname, date, free, nproc'],
  storage: ['Storage usage', 'df, lsblk'],
  status: ['Service status', 'systemctl status / is-active'],
  logs: ['Service logs', 'journalctl -u UNIT -n 1…500'],
  restart: ['Restart service', 'systemctl restart'],
}
export const sshChannelKeys = [
  'allow_sftp',
  'allow_tcp_forwarding',
  'allow_remote_tcp_forwarding',
  'allow_streamlocal_forwarding',
  'allow_agent_forwarding',
  'allow_x11_forwarding',
]

export type PolicyKind = RestrictedPolicy['kind']
const byType: Record<string, PolicyKind> = {
  'mysql-tunnel': 'mysql_query_only',
  'postgres-tunnel': 'postgres_query_only',
  'redis-tunnel': 'redis_query_only',
  'http-tunnel': 'http_routes',
  'ssh-tunnel': 'ssh_restricted',
}
export function enforcedKind(typeId: string): PolicyKind | undefined {
  return Object.hasOwn(byType, typeId) ? byType[typeId] : undefined
}
export function isSql(kind?: string): kind is SqlReadPolicy['kind'] {
  return kind === 'mysql_query_only' || kind === 'postgres_query_only'
}
export function isReadOnly(kind?: string) {
  return isSql(kind) || kind === 'redis_query_only'
}
export function policyName(kind: PolicyKind, transparent = false) {
  if (kind === 'http_routes') return transparent ? 'Basic HTTP limits' : 'Approved routes'
  if (kind === 'ssh_restricted')
    return transparent ? 'Existing channel permissions' : 'Restricted SSH'
  if (transparent) return kind === 'redis_query_only' ? 'Unrestricted Redis' : 'Unrestricted SQL'
  return 'Gateway-enforced read-only'
}

export interface AccessDraft {
  binding?: import('./permissions').Binding
  kind: PolicyKind | 'transparent' | 'unsupported'
  tables: { name: string; columns: string }[]
  allowCatalog: boolean
  limits: SqlReadPolicy['limits']
  confirmed: boolean
  redis: { database: number; prefixes: string; commands: string[] }
  routes: { method: string; path: string; query: string; body: string }[]
  controlled: { template: string; services: string; deny: string[]; approve: string[]; ai: boolean }
  ssh: { exec: SshAccessPolicy['exec']; commands: string; shell: boolean; pty: boolean }
}

export function blankRoute() {
  return { method: 'GET', path: '', query: '', body: '' }
}

// Only hydrate a saved rule if the editor can round-trip every field. Unknown
// capabilities must not disappear on save, even on an older console.
export function sameValue(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a))
    return Array.isArray(b) && a.length === b.length && a.every((item, i) => sameValue(item, b[i]))
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(b)) return false
  return (
    Object.keys(a).length === Object.keys(b).length &&
    Object.entries(a).every(
      ([key, value]) =>
        Object.hasOwn(b, key) && sameValue(value, (b as Record<string, unknown>)[key]),
    )
  )
}

export function accessDraft(
  kind?: PolicyKind,
  config?: Record<string, unknown>,
  jump = false,
): AccessDraft {
  const draft: AccessDraft = {
    kind: kind && !config && (isReadOnly(kind) || jump) ? kind : 'transparent',
    tables: [],
    allowCatalog: false,
    limits: { rows: 1000, response_bytes: 8388608, timeout_ms: 10000 },
    confirmed: false,
    redis: { database: 0, prefixes: '', commands: ['GET'] },
    routes: [blankRoute()],
    controlled: { template: 'diagnostic', services: '', deny: [], approve: [], ai: false },
    ssh: { exec: 'fixed', commands: '', shell: false, pty: false },
  }
  if (config?.permission_template)
    draft.binding = JSON.parse(JSON.stringify(config.permission_template))
  const saved = config?.access_policy as RestrictedPolicy | { kind: 'transparent' } | undefined
  if (saved === undefined || sameValue(saved, { kind: 'transparent' })) return draft
  if (!kind || saved?.kind !== kind) return { ...draft, kind: 'unsupported' }
  try {
    draft.kind = kind
    if ('limits' in saved) draft.limits = { ...saved.limits }
    switch (saved.kind) {
      case 'mysql_query_only':
      case 'postgres_query_only':
        draft.tables = saved.tables.map(({ name, columns }) => ({
          name,
          columns: columns.join(', '),
        }))
        draft.allowCatalog = saved.allow_catalog
        break
      case 'redis_query_only':
        draft.redis = {
          database: saved.database,
          prefixes: saved.key_prefixes.join('\n'),
          commands: [...saved.commands],
        }
        break
      case 'http_routes':
        draft.routes = saved.routes.map(({ method, path, query, body_fields }) => ({
          method,
          path,
          query: query.join(', '),
          body: body_fields.join(', '),
        }))
        break
      case 'ssh_restricted':
        if (saved.controlled)
          draft.controlled = {
            ...saved.controlled,
            services: saved.controlled.services.join('\n'),
            deny: [...saved.controlled.deny],
            approve: [...saved.controlled.approve],
          }
        draft.ssh = {
          exec: saved.exec,
          commands: saved.commands.join('\n'),
          shell: saved.allow_shell,
          pty: saved.allow_pty,
        }
        break
    }
    if (sameValue(saved, restrictedPolicy(draft, String(config?.database ?? ''), jump)))
      return draft
  } catch {
    // Malformed or newer rules remain blocked in the editor.
  }
  return { ...draft, kind: 'unsupported' }
}

export function selectedColumns(input: string): string[] {
  return input.trim() ? input.split(',').map((column) => column.trim()) : []
}
export function hasSqlRules(draft: AccessDraft): boolean {
  return draft.tables.some((row) => !!(row.name.trim() || row.columns.trim()))
}
function validSqlName(input: string, kind: SqlReadPolicy['kind']): boolean {
  return (
    /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/.test(input) &&
    (kind === 'mysql_query_only' || (input.length <= 63 && !/^pg_/i.test(input)))
  )
}
export function validSqlDatabase(input: string, kind: SqlReadPolicy['kind']): boolean {
  const system =
    kind === 'mysql_query_only'
      ? ['mysql', 'sys', 'performance_schema', 'information_schema']
      : ['postgres', 'template0', 'template1', 'information_schema']
  return validSqlName(input, kind) && !system.includes(input.toLowerCase())
}
function limits(draft: AccessDraft) {
  for (const key of Object.keys(queryLimits) as (keyof typeof queryLimits)[]) {
    const value = draft.limits[key]
    const { min, max } = queryLimits[key]
    if (!Number.isInteger(value) || value < min || value > max)
      throw new Error('Enter whole numbers within the displayed query limits.')
  }
  return {
    rows: draft.limits.rows,
    response_bytes: draft.limits.response_bytes,
    timeout_ms: draft.limits.timeout_ms,
  }
}
export function sqlPolicy(draft: AccessDraft, database: string): SqlReadPolicy {
  const { kind } = draft
  if (!isSql(kind) || !validSqlDatabase(database, kind))
    throw new Error('Enter a valid database name in General.')
  const tables: SqlTableAccess[] = []
  const seen = new Set<string>()
  let count = 0
  for (const row of draft.tables) {
    const name = row.name.trim()
    const columns = selectedColumns(row.columns)
    if (!name && !columns.length) continue
    if (
      !validSqlName(name, kind) ||
      !columns.length ||
      !columns.every((column) => validSqlName(column, kind))
    )
      throw new Error(
        'Enter a table and explicit column names. Use letters, numbers or underscores, starting with a letter or underscore.',
      )
    if (
      seen.has(name.toLowerCase()) ||
      new Set(columns.map((column) => column.toLowerCase())).size !== columns.length
    )
      throw new Error('Remove duplicate table or column names.')
    seen.add(name.toLowerCase())
    count += columns.length
    tables.push({ name, columns })
  }
  if (count > 2048 || tables.length > 128)
    throw new Error('Select at most 128 tables and 2,048 columns.')
  if (typeof draft.allowCatalog !== 'boolean') throw new Error('Invalid configuration.')
  return { kind, database, tables, allow_catalog: draft.allowCatalog, limits: limits(draft) }
}

export function acceptsBody(method: string) {
  return ['POST', 'PUT', 'PATCH'].includes(method)
}
function names(raw: string) {
  const list = selectedColumns(raw)
  if (
    list.some((name) =>
      [
        '_method',
        'x-http-method-override',
        'x-method-override',
        '__proto__',
        'prototype',
        'constructor',
      ].includes(name.toLowerCase()),
    )
  )
    throw new Error('Remove reserved method override and prototype field names.')
  if (
    list.length > 32 ||
    new Set(list).size !== list.length ||
    list.some((name) => !/^[a-zA-Z0-9_-]{1,64}$/.test(name))
  )
    throw new Error(
      'Choose up to 32 unique field names using letters, numbers, underscores or hyphens.',
    )
  return list
}
function httpPolicy(draft: AccessDraft): HttpRoutePolicy {
  const seen = new Set<string>()
  if (!draft.routes.length || draft.routes.length > 64)
    throw new Error('Add between 1 and 64 exact HTTP routes.')
  const routes = draft.routes.map(({ method, path, query, body }) => {
    if (
      !routeMethods.includes(method) ||
      !/^\/[a-zA-Z0-9_/.-]{0,511}$/.test(path) ||
      path.includes('//') ||
      path.split('/').some((part) => part === '.' || part === '..')
    )
      throw new Error(
        'Use an exact path beginning with / and no wildcards, dot segments or repeated slashes.',
      )
    const id = method + ' ' + path
    if (seen.has(id)) throw new Error('Remove duplicate HTTP methods and paths.')
    seen.add(id)
    return {
      method,
      path,
      query: names(query),
      body_fields: acceptsBody(method) ? names(body) : [],
    }
  })
  return { kind: 'http_routes', routes }
}

function lines(text: string) {
  return text.split(/\r?\n/).filter((line) => line !== '')
}
function validPrefix(prefix: string) {
  return (
    !!prefix.trim() &&
    prefix.trim() === prefix &&
    new TextEncoder().encode(prefix).byteLength <= 128 &&
    !/[*?[\]\\]|\p{Cc}/u.test(prefix)
  )
}
function sshPolicy(draft: AccessDraft, jump: boolean): SshAccessPolicy {
  const { exec, shell, pty } = draft.ssh
  if (
    !Object.hasOwn(sshExecOptions, exec) ||
    (jump && exec !== 'fixed' && exec !== 'controlled') ||
    typeof shell !== 'boolean' ||
    typeof pty !== 'boolean'
  )
    throw new Error('Invalid SSH channel permissions.')
  if (exec === 'controlled') {
    const c = draft.controlled
    const services = lines(c.services)
    const groups = [...c.deny, ...c.approve]
    if (
      !['diagnostic', 'operations', 'custom'].includes(c.template) ||
      typeof c.ai !== 'boolean' ||
      groups.some((g) => !Object.hasOwn(shellGroups, g)) ||
      groups.length !== new Set(groups).size ||
      (c.template === 'custom' && !groups.includes('restart'))
    )
      throw new Error('Invalid SSH channel permissions.')
    if (
      (c.template === 'operations' && !services.length) ||
      new Set(services).size !== services.length ||
      services.length > 64 ||
      services.some(
        (s) =>
          s.length > 100 || s.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*\.service$/.test(s),
      )
    )
      throw new Error(
        'Enter unique service units, one per line. Safe operations requires at least one unit.',
      )
    return {
      kind: 'ssh_restricted',
      exec,
      commands: [],
      allow_shell: true,
      allow_pty: true,
      controlled: { ...c, services },
    }
  }
  const commands = exec === 'fixed' ? lines(draft.ssh.commands) : []
  if (
    exec === 'fixed' &&
    (!commands.length ||
      commands.length > 64 ||
      new Set(commands).size !== commands.length ||
      commands.some(
        (command) =>
          command.length > 256 || !/^[A-Za-z0-9/.:_,@+-]+(?: [A-Za-z0-9/.:_,@+-]+)*$/.test(command),
      ))
  )
    throw new Error(
      'Enter 1–64 unique fixed commands. Use single spaces and no shell operators or variables.',
    )
  return {
    kind: 'ssh_restricted',
    exec,
    commands,
    allow_shell: exec !== 'fixed' && shell,
    allow_pty: exec !== 'fixed' && (exec !== 'disabled' || shell) && pty,
  }
}

export function restrictedPolicy(
  draft: AccessDraft,
  database: string,
  jump = false,
): RestrictedPolicy {
  switch (draft.kind) {
    case 'mysql_query_only':
    case 'postgres_query_only':
      return sqlPolicy(draft, database)
    case 'redis_query_only': {
      const { database: index, commands } = draft.redis
      if (!Number.isInteger(index) || index < 0 || index > 65535)
        throw new Error('Enter a Redis database number from 0 to 65535.')
      const prefixes = lines(draft.redis.prefixes)
      if (
        !prefixes.length ||
        prefixes.length > 64 ||
        !prefixes.every(validPrefix) ||
        new Set(prefixes).size !== prefixes.length
      )
        throw new Error(
          'Enter 1–64 unique literal prefixes of up to 128 bytes each, without wildcards or control characters.',
        )
      if (
        !commands.length ||
        !commands.every((item) => redisCommands.includes(item)) ||
        new Set(commands).size !== commands.length
      )
        throw new Error('Choose at least one supported Redis read command.')
      return {
        kind: draft.kind,
        database: index,
        key_prefixes: prefixes,
        commands: [...commands],
        limits: limits(draft),
      }
    }
    case 'http_routes':
      return httpPolicy(draft)
    case 'ssh_restricted':
      return sshPolicy(draft, jump)
    default:
      throw new Error('Invalid configuration.')
  }
}
