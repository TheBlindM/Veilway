import { policyImpact } from '../../src/lib/access-impact'
import { afterEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { api, ApiError, type OperationAudit } from '../../src/lib/api'
import {
  hasSqlRules,
  accessDraft,
  restrictedPolicy,
  sqlPolicy,
  validSqlDatabase,
} from '../../src/lib/access-policy'
import OperationReviews from '../../src/features/usage/OperationReviews.vue'
import OperationAudits from '../../src/features/usage/OperationAudits.vue'
import SqlAccessRules from '../../src/features/applications/SqlAccessRules.vue'
import BaseSelect from '../../src/components/base/BaseSelect.vue'

afterEach(() => vi.restoreAllMocks())

function pending<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

it('keeps legacy transparency distinct from new read-only and refuses unsupported rules', () => {
  expect(accessDraft('mysql_query_only').kind).toBe('mysql_query_only')
  expect(accessDraft('mysql_query_only', {}).kind).toBe('transparent')
  expect(accessDraft('mysql_query_only', { access_policy: { kind: 'transparent' } }).kind).toBe(
    'transparent',
  )
  for (const access_policy of [
    null,
    {},
    { kind: 'mysql_query_only' },
    { kind: 'future' },
    { kind: 'transparent', extra: true },
  ]) {
    expect(accessDraft('mysql_query_only', { access_policy }).kind).toBe('unsupported')
  }
})

it('round trips explicit column grants independently of catalog discovery and trims manual input', () => {
  const policy = accessDraft('mysql_query_only')
  expect(hasSqlRules(policy)).toBe(false)
  policy.tables.push({ name: ' orders ', columns: 'id,   status ' })
  expect(hasSqlRules(policy)).toBe(true)
  policy.limits.rows = 50
  const saved = sqlPolicy(policy, 'shop')
  expect(saved.tables).toEqual([{ name: 'orders', columns: ['id', 'status'] }])
  expect(saved.allow_catalog).toBe(false)
  const hydrated = accessDraft('mysql_query_only', { database: 'shop', access_policy: saved })
  expect(sqlPolicy(hydrated, 'shop')).toEqual(saved)
  hydrated.limits.rows = 100
  expect(saved.limits.rows).toBe(50)
  expect(accessDraft('mysql_query_only', { database: 'changed', access_policy: saved }).kind).toBe(
    'unsupported',
  )
})

it('compares grants by table and column and flags independent increases in access', () => {
  const draft = accessDraft('mysql_query_only')
  draft.tables = [
    { name: 'orders', columns: 'id, status' },
    { name: 'returns', columns: 'id' },
  ]
  draft.limits.rows = 20
  const target = { host: 'db', port: 3306 }
  const saved = { ...target, database: 'shop', access_policy: sqlPolicy(draft, 'shop') }
  const diff = () => policyImpact(saved, target, sqlPolicy(draft, 'shop'))
  draft.tables.reverse()
  draft.tables[1].columns = 'status, id'
  expect(diff()).toBeUndefined()
  draft.tables = [{ name: 'orders', columns: 'id' }]
  expect(diff()?.expanded).toBe(false)
  expect(diff()?.details).toContain('Tables +0 / −1 · columns +0 / −2')
  draft.tables.push({ name: 'pending', columns: 'id' })
  expect(diff()?.expanded).toBe(true)
  expect(diff()?.details).toContain('Tables +1 / −1 · columns +1 / −2')
  expect(diff()?.details).toContain('New access to pending.id')
  draft.tables.pop()
  draft.allowCatalog = true
  expect(diff()?.expanded).toBe(true)
  expect(diff()?.details).toContain('Schema discovery enabled')
  draft.allowCatalog = false
  draft.limits.rows = 100
  expect(diff()?.expanded).toBe(true)
  expect(diff()?.details).toContain('Maximum rows  20 → 100')
  draft.limits.rows = 10
  expect(diff()?.expanded).toBe(false)
  target.port = 3307
  expect(diff()?.expanded).toBe(true)
  expect(diff()?.details).toContain('Tables +1 / −2 · columns +1 / −3')
})

it('rejects ambiguous or incomplete grants, invalid databases and unsafe limits', () => {
  for (const database of [
    'sys',
    'MySQL',
    'performance_schema',
    'information_schema',
    'db.table',
    '01',
    'db name',
    '',
  ]) {
    expect(validSqlDatabase(database, 'mysql_query_only')).toBe(false)
  }
  for (const columns of ['', '*', 'id,', 'id,ID', '(id)', 'a.b']) {
    const policy = accessDraft('mysql_query_only')
    policy.tables = [{ name: 'orders', columns }]
    expect(() => sqlPolicy(policy, 'shop')).toThrow()
  }
  const policy = accessDraft('mysql_query_only')
  policy.tables = [
    { name: 'orders', columns: 'id' },
    { name: 'Orders', columns: 'amount' },
  ]
  expect(() => sqlPolicy(policy, 'shop')).toThrow('duplicate')
  policy.tables.pop()
  for (const limits of [
    { rows: 0 },
    { rows: 1.5 },
    { rows: 1001 },
    { response_bytes: 1023 },
    { timeout_ms: 10001 },
  ]) {
    expect(() => sqlPolicy({ ...policy, limits: { ...policy.limits, ...limits } }, 'shop')).toThrow(
      'whole numbers',
    )
  }
})

it('drops catalog results for a replaced configuration', async () => {
  const request = pending<{ tables: { name: string; columns: string[] }[] }>()
  vi.spyOn(api, 'getSqlCatalog').mockReturnValue(request.promise)
  const saved = {
    id: 'app',
    config_version: 1,
    config: { host: 'db', database: 'shop' },
  }
  const wrapper = mount(SqlAccessRules, {
    props: {
      modelValue: accessDraft('mysql_query_only'),
      slug: 'demo',
      database: 'shop',
      host: 'db',
      port: 3306,
      tls: true,

      saved,
    },
  })
  void wrapper.vm.loadCatalog()
  await wrapper.setProps({ saved: { ...saved, config_version: 2 } })
  request.resolve({ tables: [{ name: 'outdated', columns: ['id'] }] })
  await flushPromises()
  expect(wrapper.text()).not.toContain('outdated')
  expect(wrapper.text()).toContain('Load saved tables')
  wrapper.unmount()
})

function record(id: string): OperationAudit {
  return {
    id,
    application_id: 'app',
    application_name: 'Shop',
    session_id: 'session',
    sequence: 1,
    runtime_session_id: 'runtime',
    user_id: null,
    user_name: null,
    client_type: null,
    device_id: 'device',
    policy_revision: 3,
    operation: 'query',
    reason: 'ALLOWED',
    outcome: 'unknown',
    decision: 'allow',
    delivery_interrupted: false,
    rows: null,
    bytes: null,
    latency_ms: null,
    occurred_at: '2026-12-26T12:00:00Z',
  }
}

it('keeps available scopes visible, ignores late pages and clears rows when access is revoked', async () => {
  const first = pending<OperationAudit[]>()
  const list = vi.spyOn(api, 'listOperationAudits')
  list.mockImplementation((slug, filter) => {
    if (slug === 'other') return Promise.reject(new ApiError('DENIED', 'Denied', 403))
    if (filter.decision === 'allow') return Promise.resolve([record('fresh')])
    return first.promise
  })
  const wrapper = mount(OperationAudits, {
    props: { scopes: [{ slug: 'team' }, { slug: 'other' }] },
  })
  const decision = wrapper
    .findAllComponents(BaseSelect)
    .find((item) => item.props('label') === 'Decision')!
  decision.vm.$emit('update:modelValue', 'allow')
  await flushPromises()
  expect(wrapper.text()).toContain('Outcome unknown')
  expect(wrapper.text()).toContain('higher workspace role')
  first.resolve([{ ...record('outdated'), decision: 'deny', outcome: 'not_sent' }])
  await flushPromises()
  expect(wrapper.text()).toContain('fresh')
  expect(wrapper.text()).not.toContain('outdated')
  list.mockRejectedValue(new ApiError('DENIED', 'Denied', 403))
  await wrapper.vm.load()
  expect(wrapper.text()).not.toContain('Shop')
  wrapper.unmount()
})

it('scopes PostgreSQL names to the public schema and excludes system databases', () => {
  const draft = accessDraft('postgres_query_only')
  draft.tables = [{ name: 'orders', columns: 'id, status' }]
  const saved = restrictedPolicy(draft, 'shop')
  expect(saved.kind).toBe('postgres_query_only')
  expect(accessDraft('postgres_query_only', { database: 'shop', access_policy: saved })).toEqual(
    draft,
  )
  expect(accessDraft('mysql_query_only', { database: 'shop', access_policy: saved }).kind).toBe(
    'unsupported',
  )
  for (const db of ['postgres', 'template1', 'pg_temp', 'a'.repeat(64)]) {
    expect(() => restrictedPolicy(draft, db)).toThrow()
  }
  for (const name of ['pg_authid', 'public.orders', 'a'.repeat(64)]) {
    draft.tables[0].name = name
    expect(() => restrictedPolicy(draft, 'shop')).toThrow()
  }
})

it('validates Redis command, prefix and database grants without broadening literal prefixes', () => {
  const draft = accessDraft('redis_query_only')
  expect(() => restrictedPolicy(draft, '')).toThrow()
  draft.redis = { database: 3, prefixes: 'orders:\npaid:', commands: ['GET', 'MGET'] }
  const saved = restrictedPolicy(draft, '')
  expect(saved).toMatchObject({
    database: 3,
    key_prefixes: ['orders:', 'paid:'],
    commands: ['GET', 'MGET'],
  })
  expect(accessDraft('redis_query_only', { access_policy: saved })).toEqual(draft)
  for (const prefix of ['*', '?', '[abc]', 'trailing\\', 'tab\t', '中'.repeat(43), 'same\nsame']) {
    draft.redis.prefixes = prefix
    expect(() => restrictedPolicy(draft, '')).toThrow()
  }
  draft.redis.prefixes = 'orders:'
  draft.redis.commands = ['SET']
  expect(() => restrictedPolicy(draft, '')).toThrow()
  draft.redis.commands = ['GET']
  draft.redis.database = -1
  expect(() => restrictedPolicy(draft, '')).toThrow()
})

it('round trips exact HTTP routes and rejects duplicate or ambiguous paths', () => {
  const draft = accessDraft('http_routes')
  expect(draft.kind).toBe('transparent')
  draft.kind = 'http_routes'
  const route = { method: 'POST', path: '/v1/orders', query: 'id', body: 'amount, status' }
  draft.routes = [route]
  const saved = restrictedPolicy(draft, '')
  expect(saved).toMatchObject({
    routes: [
      { method: 'POST', path: '/v1/orders', query: ['id'], body_fields: ['amount', 'status'] },
    ],
  })
  expect(accessDraft('http_routes', { access_policy: saved })).toEqual(draft)
  route.method = 'GET'
  expect(restrictedPolicy(draft, '')).toMatchObject({ routes: [{ body_fields: [] }] })
  for (const bad of ['orders', '//v1', '/orders/../user', '/orders/*', '/orders?a=1']) {
    route.path = bad
    expect(() => restrictedPolicy(draft, '')).toThrow()
  }
  route.path = '/orders'
  draft.routes.push({ ...route })
  expect(() => restrictedPolicy(draft, '')).toThrow()
})

it('keeps fixed SSH commands separate from unrestricted modes and requires fixed on JumpServer', () => {
  expect(accessDraft('ssh_restricted').kind).toBe('transparent')
  const draft = accessDraft('ssh_restricted', undefined, true)
  draft.ssh = { exec: 'fixed', commands: 'id\nuname -a', shell: true, pty: true }
  const saved = restrictedPolicy(draft, '', true)
  expect(saved).toMatchObject({
    exec: 'fixed',
    commands: ['id', 'uname -a'],
    allow_shell: false,
    allow_pty: false,
  })
  expect(accessDraft('ssh_restricted', { access_policy: saved }, true).ssh).toEqual({
    ...draft.ssh,
    shell: false,
    pty: false,
  })
  for (const bad of ['id\nid', 'shell $USER', 'id; id', 'id  -u', 'uname\t-a', '']) {
    draft.ssh.commands = bad
    expect(() => restrictedPolicy(draft, '', true)).toThrow()
  }
  draft.ssh.exec = 'any'
  expect(() => restrictedPolicy(draft, '', true)).toThrow()
  expect(restrictedPolicy(draft, '')).toMatchObject({
    exec: 'any',
    commands: [],
    allow_shell: true,
    allow_pty: true,
  })
  draft.ssh.exec = 'disabled'
  draft.ssh.shell = false
  expect(restrictedPolicy(draft, '')).toMatchObject({
    exec: 'disabled',
    commands: [],
    allow_shell: false,
    allow_pty: false,
  })
})

it('round trips controlled JumpServer without exposing remote PTY or raw commands', () => {
  const draft = accessDraft('ssh_restricted', undefined, true)
  draft.ssh.exec = 'controlled'
  draft.ssh.commands = 'echo ignored'
  draft.controlled = {
    template: 'operations',
    deny: ['storage'],
    approve: ['logs'],
    services: 'worker.service',
    ai: true,
  }
  const saved = restrictedPolicy(draft, '', true)
  expect(saved).toMatchObject({
    exec: 'controlled',
    commands: [],
    controlled: { services: ['worker.service'], ai: true },
  })
  const restored = accessDraft('ssh_restricted', { access_policy: saved }, true)
  expect(restrictedPolicy(restored, '', true)).toEqual(saved)
  draft.controlled.services = '--system.service'
  expect(() => restrictedPolicy(draft, '', true)).toThrow()
  draft.controlled.services = ''
  expect(() => restrictedPolicy(draft, '', true)).toThrow()
})

it('approves a single pending command in the original workspace and removes the row', async () => {
  const entry = {
    id: 'review-id',
    session: 'session',
    device: 'device',
    application: 'worker',
    revision: 2,
    target: 'deploy@demo',
    command: 'uptime',
    group: 'system',
    ai: 'unavailable',
    expires_at: Math.floor(Date.now() / 1000) + 60,
  }
  vi.spyOn(api, 'listOperationReviews').mockResolvedValueOnce([entry]).mockResolvedValue([])
  const decide = vi.spyOn(api, 'decideOperationReview').mockResolvedValue({ accepted: true })
  const w = mount(OperationReviews, { props: { slugs: ['ws'] } })
  try {
    await flushPromises()
    expect(w.text()).toContain('Model unavailable')
    await w
      .findAll('button')
      .find((b) => b.text() === 'Allow once')!
      .trigger('click')
    await flushPromises()
    expect(decide).toHaveBeenCalledWith('ws', 'review-id', 'once')
    expect(w.text()).not.toContain('uptime')
  } finally {
    w.unmount()
  }
})

it('validates policy transitions before changing the submitted config', async () => {
  const { preparePolicy } = await import('../../src/features/applications/policy-submission')
  const draft = accessDraft('mysql_query_only')
  draft.tables = [{ name: 'orders', columns: 'id' }]
  const input = {
    draft,
    kind: 'mysql_query_only' as const,
    config: { database: 'shop', tls: true },
    locked: true,
    menuOnly: false,
    jumpServer: false,
    confirmCommands: false,
    editing: true,
  }
  expect(preparePolicy({ ...input, config: { ...input.config, tls: false } })).toMatchObject({
    tab: 'general',
  })
  expect(preparePolicy(input)).toMatchObject({
    fields: { access_policy: { kind: 'mysql_query_only' } },
  })
  expect(input.config).not.toHaveProperty('access_policy')
  draft.kind = 'transparent'
  expect(preparePolicy(input)).toMatchObject({ tab: 'capabilities' })
  expect(preparePolicy({ ...input, locked: false, confirmCommands: true })).toMatchObject({
    tab: 'capabilities',
  })
  draft.confirmed = true
  expect(preparePolicy({ ...input, locked: false, confirmCommands: true })).toMatchObject({
    fields: { access_policy: { kind: 'transparent' } },
  })
})
