import type { ApplicationDetail } from '../../lib/api'
import type { PolicyImpact } from '../../lib/access-impact'
import {
  isSql,
  restrictedPolicy,
  sameValue,
  validSqlDatabase,
  type AccessDraft,
  type PolicyKind,
} from '../../lib/access-policy'
import { t } from '../../lib/i18n'

type Input = {
  draft: AccessDraft
  kind: PolicyKind
  config: Record<string, unknown>
  saved?: Pick<ApplicationDetail, 'config' | 'policy'> | null
  locked: boolean
  menuOnly: boolean
  jumpServer: boolean
  confirmCommands: boolean
  editing: boolean
  impact?: PolicyImpact
}

type Submission =
  | { tab: 'general' | 'capabilities'; message: string; focus?: string }
  | { fields: Record<string, unknown>; confirmations: string[] }

// Calculate the complete change before mutating the submitted configuration.
export function preparePolicy(input: Input): Submission {
  const { draft, kind, config, saved } = input
  if (input.menuOnly && input.locked)
    return {
      tab: 'general',
      message: t('A restricted JumpServer application cannot switch to a human-only menu.'),
    }
  if (draft.kind !== kind && (draft.kind !== 'transparent' || input.locked))
    return {
      tab: 'capabilities',
      message: t(
        'This console cannot edit the saved access policy. Update the console before saving.',
      ),
    }
  if (input.confirmCommands && !draft.confirmed)
    return {
      tab: 'capabilities',
      message: t(
        isSql(kind)
          ? 'Confirm unrestricted SQL before saving.'
          : 'Confirm unrestricted commands before saving.',
      ),
    }
  if (draft.kind === 'transparent')
    return {
      fields:
        !saved || saved.config?.access_policy !== undefined
          ? { access_policy: { kind: 'transparent' } }
          : {},
      confirmations: [],
    }
  if (draft.kind === 'redis_query_only' && config.tls === false)
    return { tab: 'general', message: t('Turn on TLS in General for Redis read-only access.') }
  if (
    isSql(draft.kind) &&
    (typeof config.database !== 'string' ||
      !validSqlDatabase(config.database, draft.kind) ||
      config.tls === false)
  )
    return {
      tab: 'general',
      message: t('Set a valid database name and turn on TLS for read-only access.'),
      focus: '[data-config-field="database"]',
    }
  let policy
  try {
    policy = restrictedPolicy(draft, String(config.database ?? ''), input.jumpServer)
  } catch (cause) {
    return {
      tab: 'capabilities',
      message: t(cause instanceof Error ? cause.message : 'Invalid configuration.'),
    }
  }
  const confirmations: string[] = []
  if (saved && !sameValue(saved.config?.permission_template, draft.binding))
    confirmations.push(
      t(
        'Update template permissions? Existing connections will close. This can expand access within the application scope.',
      ),
    )
  if (saved && (saved.policy.enabled || input.editing) && input.impact) {
    confirmations.push(
      [
        t(
          input.impact.expanded
            ? 'Access will expand for this application and all shares.'
            : 'The new policy applies to this application and all shares.',
        ),
        ...input.impact.details,
        t(
          'Save this operation policy? Existing connections will close and basic permissions cannot be restored.',
        ),
      ].join('\n\n'),
    )
  }
  return {
    fields: {
      access_policy: policy,
      ...(draft.binding ? { permission_template: draft.binding } : {}),
    },
    confirmations,
  }
}
