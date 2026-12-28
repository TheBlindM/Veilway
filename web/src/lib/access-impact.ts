import type { RestrictedPolicy, SqlReadPolicy } from './api'
import {
  shellGroups,
  accessDraft,
  queryLimits,
  selectedColumns,
  sshChannelKeys,
} from './access-policy'
import { t } from './i18n'

export interface PolicyImpact {
  expanded: boolean
  details: string[]
}

function sqlPolicyImpact(
  saved: Record<string, unknown>,
  target: { host: string; port: number },
  next: SqlReadPolicy,
): PolicyImpact | undefined {
  const previous = accessDraft(next.kind, saved)
  if (previous.kind === 'unsupported') return
  if (previous.kind === 'transparent')
    return {
      expanded: false,
      details: [
        t('Unrestricted SQL will be replaced by read-only access.'),
        t('Selected tables {tables} · columns {columns}', {
          tables: next.tables.length,
          columns: next.tables.reduce((total, table) => total + table.columns.length, 0),
        }),
      ],
    }

  const moved =
    saved.host !== target.host ||
    Number(saved.port ?? (next.kind === 'mysql_query_only' ? 3306 : 5432)) !== target.port ||
    saved.database !== next.database
  // A table on another endpoint is a different grant, even if its name matches.
  const before = new Set(previous.tables.map((row) => row.name))
  const after = new Set(next.tables.map((row) => row.name))
  const oldColumns = new Set(
    previous.tables.flatMap((row) =>
      selectedColumns(row.columns).map((name) => `${row.name}.${name}`),
    ),
  )
  const newColumns = new Set(
    next.tables.flatMap((row) => row.columns.map((name) => `${row.name}.${name}`)),
  )
  const difference = (from: Set<string>, to: Set<string>) =>
    [...from].filter((name) => moved || !to.has(name))
  const granted = difference(newColumns, oldColumns)
  const revoked = difference(oldColumns, newColumns)
  const details: string[] = []
  let expanded = granted.length > 0
  if (moved)
    details.push(t('The server or database changed. Review all grants for the new target.'))
  if (granted.length || revoked.length) {
    details.push(
      t('Tables +{added} / −{removed} · columns +{granted} / −{revoked}', {
        added: difference(after, before).length,
        removed: difference(before, after).length,
        granted: granted.length,
        revoked: revoked.length,
      }),
    )
    const preview = (columns: string[]) =>
      columns.slice(0, 4).join(', ') + (columns.length > 4 ? '…' : '')
    if (granted.length) details.push(t('New access to {columns}', { columns: preview(granted) }))
    if (revoked.length)
      details.push(t('Removing access to {columns}', { columns: preview(revoked) }))
  }
  if (previous.allowCatalog !== next.allow_catalog) {
    expanded ||= next.allow_catalog
    details.push(t(next.allow_catalog ? 'Schema discovery enabled' : 'Schema discovery disabled'))
  }
  const change = { expanded, details }
  compareLimits(change, previous.limits, next.limits)
  if (details.length) return change
}

function compareLimits(
  change: PolicyImpact,
  previous: SqlReadPolicy['limits'],
  next: SqlReadPolicy['limits'],
) {
  for (const key of Object.keys(queryLimits) as (keyof typeof queryLimits)[]) {
    const from = previous[key]
    const to = next[key]
    if (from === to) continue
    change.expanded ||= to > from
    change.details.push(`${t(queryLimits[key].label)}  ${from} → ${to}`)
  }
}

function grants(rule: RestrictedPolicy, target: Record<string, unknown>): string[] {
  switch (rule.kind) {
    case 'redis_query_only':
      return [
        ...rule.commands,
        ...rule.key_prefixes.map((prefix) => t('Key prefix {prefix}', { prefix })),
      ]
    case 'http_routes':
      return rule.routes.flatMap((route) => {
        const id = route.method + ' ' + route.path
        return [
          id,
          ...route.query.map((field) => id + ' ?' + field),
          ...route.body_fields.map((field) => id + ' JSON ' + field),
        ]
      })
    case 'ssh_restricted':
      if (rule.controlled) {
        const p = rule.controlled
        return [
          t('Controlled shell'),
          ...p.services,
          ...Object.entries(shellGroups)
            .filter(
              ([k]) => !p.deny.includes(k) && (k !== 'restart' || p.template !== 'diagnostic'),
            )
            .flatMap(([k, [name]]) => [
              t(name),
              ...(k === 'restart' || p.approve.includes(k) ? [] : [t(name) + ' · ' + t('Allow')]),
            ]),
          ...(!p.ai ? [t('No AI review')] : []),
        ]
      }
      return [
        ...rule.commands,
        ...(rule.exec === 'any' ? [t('Any command')] : []),
        ...(rule.allow_shell ? [t('Shell')] : []),
        ...(rule.allow_pty ? ['PTY'] : []),
        ...(rule.exec !== 'fixed' ? sshChannelKeys.filter((key) => target[key] === true) : []),
      ]
    default:
      return []
  }
}

export function policyImpact(
  saved: Record<string, unknown>,
  target: { host: string; port: number; [key: string]: unknown },
  next: RestrictedPolicy,
): PolicyImpact | undefined {
  if (next.kind === 'mysql_query_only' || next.kind === 'postgres_query_only')
    return sqlPolicyImpact(saved, target, next)
  const previous = saved.access_policy as RestrictedPolicy | { kind: 'transparent' } | undefined
  const change: PolicyImpact = { expanded: false, details: [] }
  const after = grants(next, target)
  if (!previous || previous.kind !== next.kind) {
    change.details.push(t('Switching from basic permissions to an enforced operation policy.'))
    return change
  }
  const before = grants(previous, saved)
  if (
    saved.host !== target.host ||
    Number(saved.port ?? target.port) !== target.port ||
    (previous.kind === 'redis_query_only' &&
      next.kind === 'redis_query_only' &&
      previous.database !== next.database) ||
    (previous.kind === 'http_routes' &&
      (saved.scheme !== target.scheme ||
        saved.allowed_path_prefix !== target.allowed_path_prefix)) ||
    (previous.kind === 'ssh_restricted' && saved.user !== target.user)
  ) {
    change.expanded = true
    change.details.push(t('The connection target changed. Review permissions for the new target.'))
  }
  const added = after.filter((item) => !before.includes(item))
  const removed = before.filter((item) => !after.includes(item))
  const preview = (items: string[]) =>
    items.slice(0, 4).join(', ').slice(0, 256) + (items.length > 4 ? '…' : '')
  if (added.length) {
    change.expanded = true
    change.details.push(
      t('Added permissions ({count}) · {items}', { count: added.length, items: preview(added) }),
    )
  }
  if (removed.length)
    change.details.push(
      t('Removed permissions ({count}) · {items}', {
        count: removed.length,
        items: preview(removed),
      }),
    )
  if (previous.kind === 'redis_query_only' && next.kind === 'redis_query_only')
    compareLimits(change, previous.limits, next.limits)
  if (change.details.length) return change
}
