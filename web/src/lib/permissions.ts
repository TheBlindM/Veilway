import type { RestrictedPolicy } from './api'
import { shellGroups } from './access-policy'
import { t } from './i18n'
export const families = {
  sql: 'MySQL / PostgreSQL',
  redis: 'Redis',
  http: 'HTTP',
  shell: 'SSH / JumpServer',
  fixed: 'SSH / JumpServer · Exec',
}
export type Family = keyof typeof families
export type Rules = { deny: string[]; approve: string[]; ai: boolean }
export type Binding = { id: string; version: number; follow: boolean; overrides: Rules }
export type Template = {
  id: string
  name: string
  family: Family
  rules: Rules
  version: number
  builtin: boolean
  created_at?: string
}
export type App = {
  id: string
  name: string
  config_version: number
  family: Family
  binding: Binding | null
  scope: RestrictedPolicy
}
export type Catalog = {
  templates: Template[]
  applications: App[]
  history: {
    application_id: string
    revision: number
    previous: Binding | null
    binding: Binding
    changed_at: string
  }[]
}
export const groups: Record<Family, Record<string, string[]>> = {
  sql: {
    select: ['Read rows', 'SELECT'],
    catalog: ['Browse schema', 'Tables & columns'],
    prepared: ['Prepared queries', 'PREPARE / EXECUTE'],
  },
  redis: {
    get: ['Read a value', 'GET'],
    multi: ['Multiple keys', 'MGET, EXISTS'],
    hash: ['Read hashes', 'HGET, HMGET, HGETALL, HEXISTS, HLEN'],
    metadata: ['Key metadata', 'TYPE, TTL, PTTL, STRLEN, LLEN, SCARD, ZCARD'],
  },
  http: {
    read: ['Read routes', 'GET, HEAD'],
    post: ['Submit', 'POST'],
    update: ['Update', 'PUT, PATCH'],
    delete: ['Delete', 'DELETE'],
  },
  shell: shellGroups,
  fixed: { exec: ['Fixed commands', 'Exec'] },
}
export const choices = ['Allow', 'Approval required', 'Deny']
export const empty = (): Rules => ({ deny: [], approve: [], ai: false })
export const title = (v: Template) => (v.builtin ? t(v.name) : v.name)
export const rank = (r: Rules, g: string) =>
  r.deny.includes(g) ? 2 : r.approve.includes(g) ? 1 : 0
export function merge(f: Family, ...rules: (Rules | undefined)[]) {
  const result = empty()
  for (const r of rules) if (r) result.ai ||= r.ai
  for (const group of Object.keys(groups[f])) {
    const n = Math.max(0, ...rules.map((r) => (r ? rank(r, group) : 0)))
    if (n) result[n === 2 ? 'deny' : 'approve'].push(group)
  }
  return result
}
export function effective(app: Pick<App, 'scope' | 'family' | 'binding'>, template?: Template) {
  const s = app.scope
  const baseline = empty()
  if ('allow_catalog' in s && !s.allow_catalog) baseline.deny.push('catalog')
  if (s.kind === 'ssh_restricted' && s.controlled) {
    const c = s.controlled
    if (c.template === 'diagnostic') baseline.deny.push('restart')
    else baseline.approve.push('restart')
    if (!c.services.length) baseline.deny.push('status', 'logs', 'restart')
    return merge(app.family, baseline, c, template?.rules, app.binding?.overrides)
  }
  for (const [key, [, examples]] of Object.entries(groups[app.family])) {
    const names = examples.split(', ')
    if (s.kind === 'http_routes' && !s.routes.some((r) => names.includes(r.method)))
      baseline.deny.push(key)
    if (s.kind === 'redis_query_only' && !s.commands.some((c) => names.includes(c)))
      baseline.deny.push(key)
  }
  const r = merge(app.family, baseline, template?.rules, app.binding?.overrides)
  if (app.family === 'sql' && r.deny.includes('select'))
    return merge('sql', r, { ...empty(), deny: ['prepared'] })
  return r
}
export function scopeLabel(s: RestrictedPolicy) {
  if ('tables' in s)
    return (
      s.database +
      ' · ' +
      s.tables.map((a) => a.name + ' (' + a.columns.join(', ') + ')').join(', ') +
      ' · ' +
      s.limits.rows +
      ' ' +
      t('rows')
    )
  if (s.kind === 'redis_query_only')
    return 'DB ' + s.database + ' · ' + s.key_prefixes.join(', ') + ' · ' + s.commands.join(', ')
  if (s.kind === 'http_routes') return s.routes.map((r) => r.method + ' ' + r.path).join(', ')
  if (s.kind === 'ssh_restricted')
    return s.controlled
      ? t('Controlled shell') + ' · ' + (s.controlled.services.join(', ') || t('No service units'))
      : s.commands.join(', ')
  return ''
}
export function differences(f: Family, a: Rules, b: Rules) {
  const changes = Object.entries(groups[f]).flatMap(([g, [name]]) => {
    const from = rank(a, g),
      to = rank(b, g)
    return from === to
      ? []
      : [{ wider: from > to, text: t(name) + ' · ' + t(choices[from]) + ' → ' + t(choices[to]) }]
  })
  if (a.ai !== b.ai)
    changes.push({ wider: a.ai, text: t(b.ai ? 'Enable AI review' : 'Disable AI review') })
  return changes
}
