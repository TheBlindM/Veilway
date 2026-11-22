import type { WorkspaceRole } from './api'
import { t } from './i18n'

/** Human-facing labels for space roles. */
export function workspaceRoleLabel(role?: WorkspaceRole | null): string {
  if (role === 'member') return t('Member')
  if (role === 'editor') return t('Editor')
  if (role === 'owner') return t('Owner')
  return ''
}
