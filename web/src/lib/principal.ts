import { t } from './i18n'

/**
 * Keep identifiers recognisable without letting a raw 36-character UUID dominate
 * an otherwise human-readable row.
 */
export function shortId(value: string, head = 8, tail = 4): string {
  const trimmed = value.trim()
  // Only long machine identifiers are shortened; readable ids stay untouched.
  if (trimmed.length < 24) return trimmed
  return `${trimmed.slice(0, head)}…${trimmed.slice(-tail)}`
}

/**
 * Turn principal references such as `user:<uuid>` or `agent:<uuid>` into a
 * display name when it is known, and a stable short reference otherwise.
 */
export function principalLabel(value: string, names: Record<string, string> = {}): string {
  const raw = value.trim()
  const match = /^(user|agent):(.*)$/.exec(raw)
  const kind = match?.[1]
  const id = (match?.[2] ?? raw).trim()
  if (!id || id === 'bootstrap') return t('System account')
  const label = names[id] || shortId(id)
  // Keep agent-created resources distinguishable from human ones.
  return kind === 'agent' ? `Agent ${label}` : label
}
