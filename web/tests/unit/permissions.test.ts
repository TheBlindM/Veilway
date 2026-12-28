import { expect, it } from 'vitest'
import { accessDraft } from '../../src/lib/access-policy'
import { merge, empty, effective, differences, type App } from '../../src/lib/permissions'

it('keeps approval, denial and AI restrictions when detaching a SQL template', () => {
  const template = { deny: ['catalog'], approve: ['select'], ai: true }
  const extra = { deny: ['select'], approve: ['catalog'], ai: false }
  const copy = merge('sql', template, extra)
  expect(copy).toEqual({ deny: ['select', 'catalog'], approve: [], ai: true })
  expect(differences('sql', copy, empty()).every((c) => c.wider)).toBe(true)
})
it('preserves the binding without mutating the saved rules', () => {
  const original = { id: 'sql-read', version: 1, follow: false, overrides: empty() }
  const draft = accessDraft('mysql_query_only', { permission_template: original })
  expect(draft.binding).toEqual(original)
  draft.binding!.overrides.deny.push('prepared')
  expect(original.overrides.deny).toEqual([])
})
it('does not report grants to missing routes or disabled SSH services', () => {
  const app: App = {
    name: 'Post only',
    id: 'one',
    config_version: 1,
    binding: null,
    family: 'http',
    scope: {
      kind: 'http_routes',
      routes: [{ method: 'POST', path: '/search', query: [], body_fields: [] }],
    },
  }
  expect(effective(app).deny).toEqual(['read', 'update', 'delete'])
  const result = effective({
    ...app,
    family: 'shell',
    scope: {
      kind: 'ssh_restricted',
      exec: 'controlled',
      allow_pty: true,
      allow_shell: true,
      commands: [],
      controlled: {
        template: 'diagnostic',
        services: [],
        deny: ['storage'],
        approve: ['system'],
        ai: true,
      },
    },
  })
  expect(result).toEqual({
    deny: ['storage', 'status', 'logs', 'restart'],
    approve: ['system'],
    ai: true,
  })
})
