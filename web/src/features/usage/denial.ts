import type { DenialDetail } from '../../lib/api'
import { t } from '../../lib/i18n'
import { groups } from '../../lib/permissions'
import { label, reasons } from './operation-labels'

export type Denial = {
  reason: string
  detail?: DenialDetail
  review?: { decision: string; group?: string }
  protocol?: string
  operation: string
}

const sources = {
  application: 'Application permissions',
  template: 'Permission template',
  override: 'Additional application rule',
  both: 'Template and application rule',
  review: 'Manual approval',
  ai: 'AI risk review',
  gateway: 'Gateway check',
  unknown: 'Denial reason',
}

export function sourceLabel(detail?: DenialDetail) {
  return t(sources[detail?.source ?? 'unknown'])
}

function groupName(key?: string) {
  if (!key) return ''
  for (const entries of Object.values(groups)) {
    if (Object.hasOwn(entries, key)) return t(entries[key][0])
  }
  return key
}

export function explanation({ reason, detail, review, protocol, operation }: Denial) {
  const resource = detail?.resource
  const prefix = protocol === 'postgres' ? 'public.' : ''
  switch (resource?.kind) {
    case 'column':
      return t('Column {name} is outside the application allowlist.', {
        name: prefix + resource.table + '.' + resource.name,
      })
    case 'table':
      return t('Table {name} is outside the application allowlist.', {
        name: prefix + resource.name,
      })
    case 'schema':
      return t('Schema {name} is not authorized.', { name: resource.name })
    case 'database':
      return t('Database {name} is not authorized.', { name: resource.name })
    case 'catalog':
      return t('Schema discovery is disabled.')
  }
  const group = groupName(review?.group)
  if (reason === 'TEMPLATE_DENIED') {
    if (detail?.template_name && detail.template_version)
      return t('“{name}” v{version} blocks “{group}”.', {
        name: detail.builtin ? t(detail.template_name) : detail.template_name,
        version: detail.template_version,
        group: group || t('this operation'),
      })
    return group ? t('The rule blocks “{group}”.', { group }) : t('Operation group blocked')
  }
  if (detail?.source === 'review' || reason === 'REVIEW_DENIED') {
    const message = label(
      {
        review_rejected: 'A reviewer rejected this operation.',
        review_timeout: 'No approval was received before the deadline.',
        review_cancelled: 'The approval request was cancelled.',
        review_busy: 'No room in the approval queue.',
      },
      review?.decision || '',
    )
    return [group, message || t('Approval not granted')].filter(Boolean).join(' · ')
  }
  if (detail?.source === 'ai' || reason === 'AI_DENIED')
    return [group, t('The operation was blocked by AI review.')].filter(Boolean).join(' · ')
  switch (reason) {
    case 'WRITE_DENIED':
      return t('This application only allows reads. Writes are blocked.')
    case 'RESOURCE_DENIED':
      if (protocol === 'redis') return t('The database or key is outside the authorized scope.')
      if (operation === 'init_db') return t('The selected database is not authorized.')
      return [label(reasons, reason), t('The specific resource was not recorded.')].join(' · ')
    case 'COMMAND_DENIED':
      return t('The command or its arguments are outside the permitted scope.')
    case 'ROUTE_DENIED':
      return t('The method and path do not match an allowed route.')
    default:
      return label(reasons, reason)
  }
}
