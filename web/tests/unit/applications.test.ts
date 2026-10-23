import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import { setToken, clearToken, type SshConsoleApplication } from '../../src/lib/api'
import { clearWorkspaces, refreshWorkspaces, selectWorkspace } from '../../src/app/workspace'
const spaces = [
  { id: 'one', slug: 'first', display_name: 'First team' },
  { id: 'two', slug: 'second', display_name: 'Second team' },
]
const target = (id: string, host: string): SshConsoleApplication => ({
  id,
  name: 'test-server',
  host,
  port: 22,
  user: 'developer',
  authentication: 'private_key',
  credential_ref: 'cred_shared',
  host_key_sha256: '',
  image_repo_allowlist: [],
  connection_route: { proxy: null, jump_hosts: [] },
  console_state: {
    version: 1,
    phase: 'draft',
    check_status: 'never',
    fingerprint: '',
    checked_at: null,
    error: null,
  },
})
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
function fixture() {
  const records: Record<string, SshConsoleApplication[]> = {
    first: [target('a', 'first.example.test')],
    second: [target('b', 'second.example.test')],
  }
  const requests: { path: string; body: Record<string, unknown> }[] = []
  const proposals: Record<string, unknown>[] = []
  let fail = false,
    failCheck = false
  const member = (workspace_id: string) => ({
    workspace_id,
    user: {
      id: 'user-1',
      email: 'owner@example.test',
      display_name: 'Owner',
      active: true,
      platform_admin: false,
      created_at: 0,
    },
    role: 'owner',
    active: true,
    version: 1,
  })
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer test-admin')
      if (path === '/api/v1/workspaces') return json(spaces)
      const slug = path.includes('/second/') ? 'second' : 'first'
      if (path.endsWith('/ssh-console'))
        return fail
          ? json({ error: { code: 'UPSTREAM_UNAVAILABLE', message: 'inventory unavailable' } }, 503)
          : json(records[slug])
      if (path.endsWith('/ssh-connection-proposals') && init?.method !== 'POST')
        return json({ proposals: proposals.filter((p) => p.workspace_slug === slug) })
      if (path.endsWith('/members')) return json([member(slug === 'second' ? 'two' : 'one')])
      if (path.endsWith('/credentials') && init?.method !== 'POST')
        return json([{ id: 'shared', name: 'shared SSH key', kind: 'keypair' }])
      if (
        (path.endsWith('/mysql-targets') || path.endsWith('/redis-targets')) &&
        init?.method !== 'POST'
      )
        return json([])
      const body = JSON.parse(String(init?.body || '{}'))
      requests.push({ path, body })
      if (path.endsWith('/credentials') && init?.method === 'POST')
        return json({ id: 'new-password', name: body.name, kind: body.kind }, 201)
      if (path.endsWith('/ssh-connection-proposals') && init?.method === 'POST') {
        const pending = {
          id: 'proposal-1',
          workspace_id: slug === 'second' ? 'two' : 'one',
          workspace_slug: slug,
          target_id: body.target_id,
          target_name: 'test-server',
          base: target('a', 'first.example.test'),
          proposed: body.proposed,
          note: body.note ?? null,
          status: 'pending',
          created_by: 'user-1',
          created_at: 1700000000,
        }
        proposals.push(pending)
        return json({ proposal: pending }, 201)
      }
      if (path.includes('/ssh-connection-proposals/') && path.endsWith('/approve')) {
        const proposal = proposals.find((p) => p.id === 'proposal-1') as
          Record<string, unknown> | undefined
        if (!proposal) throw new Error('unknown proposal')
        proposal.status = 'approved'
        const app = records[slug][0]
        app.host = (proposal.proposed as { host: string }).host
        app.console_state = {
          ...app.console_state,
          version: app.console_state.version + 1,
          phase: 'review',
          check_status: 'failed',
          error: 'authentication rejected',
        }
        return json({
          proposal,
          application: app,
          console_state: app.console_state,
        })
      }
      if (path.includes('/ssh-connection-proposals/') && path.endsWith('/reject')) {
        const proposal = proposals.find((p) => p.id === 'proposal-1') as
          Record<string, unknown> | undefined
        if (!proposal) throw new Error('unknown proposal')
        proposal.status = 'rejected'
        return json({ proposal })
      }
      if (path.endsWith('/ssh-targets') && init?.method === 'POST') {
        const app = {
          ...target('created', body.host),
          ...body,
          console_state: target('created', body.host).console_state,
        }
        records[slug].push(app)
        return json(app, 201)
      }
      if (path.endsWith('/check')) {
        const app = records[slug].find((a) =>
          path.includes('/' + encodeURIComponent(a.name) + '/check'),
        )
        if (!app) throw new Error('unknown checked application')
        app.console_state = {
          version: 2,
          phase: failCheck ? 'draft' : 'ready',
          check_status: failCheck ? 'failed' : 'passed',
          fingerprint: 'SHA256:unit-fixture',
          checked_at: 1700000000,
          error: failCheck ? 'authentication rejected' : null,
        }
        return json(app.console_state)
      }
      throw new Error('Unexpected API request')
    }),
  )
  return {
    records,
    requests,
    addPendingProposal: () => {
      const proposal = {
        id: 'proposal-1',
        workspace_id: 'one',
        workspace_slug: 'first',
        target_id: 'a',
        target_name: 'test-server',
        base: {
          host: 'first.example.test',
          port: 22,
          user: 'developer',
          credential_ref: 'cred_shared',
          authentication: 'private_key',
          connection_route: { proxy: null, jump_hosts: [] },
        },
        proposed: {
          host: 'new.example.test',
          port: 22,
          user: 'developer',
          credential_ref: 'cred_shared',
          authentication: 'private_key',
          connection_route: { proxy: null, jump_hosts: [] },
        },
        note: 'move host',
        status: 'pending',
        created_by: 'user-1',
        created_at: 1700000000,
      }
      proposals.push(proposal)
      return proposal
    },
    failLoad: (value: boolean) => {
      fail = value
    },
    failCheck: (value: boolean) => {
      failCheck = value
    },
  }
}
async function overview() {
  await refreshWorkspaces()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: ApplicationsPage }],
  })
  await router.push('/applications')
  const wrapper = mount(ApplicationsPage, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}
function field(name: string) {
  const label = [...document.querySelectorAll<HTMLLabelElement>('label')].find((label) =>
    label.textContent?.trim().startsWith(name),
  )
  if (!label?.control) throw new Error('Missing field ' + name)
  return new DOMWrapper(label.control)
}
function click(name: string) {
  const button = [...document.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent?.trim() === name,
  )
  if (!button) throw new Error('Missing button ' + name)
  button.click()
}
async function openCreate(wrapper: Awaited<ReturnType<typeof overview>>) {
  await wrapper
    .findAll('button')
    .find((button) => button.text() === 'New SSH application')
    ?.trigger('click')
  await flushPromises()
}
beforeEach(() => {
  clearWorkspaces()
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
  setToken('test-admin')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  clearWorkspaces()
  clearToken()
  vi.unstubAllGlobals()
})
it('shows only the current workspace and changes the inventory when the shared workspace scope changes', async () => {
  fixture()
  const wrapper = await overview()
  expect(wrapper.findAll('.application-card')).toHaveLength(1)
  expect(wrapper.text()).toContain('first.example.test')
  expect(wrapper.text()).not.toContain('second.example.test')
  selectWorkspace('second')
  await flushPromises()
  expect(wrapper.text()).toContain('second.example.test')
  expect(wrapper.text()).not.toContain('first.example.test')
  await wrapper.get('input[type=search]').setValue('does-not-exist')
  expect(wrapper.text()).toContain('No matching applications')
  wrapper.unmount()
})
it('reports a failed inventory load and retries the current scope without presenting it as an empty inventory', async () => {
  const fx = fixture()
  fx.failLoad(true)
  const wrapper = await overview()
  expect(wrapper.get('[role=alert]').text()).toContain('inventory unavailable')
  expect(wrapper.findAll('.application-card')).toHaveLength(0)
  fx.failLoad(false)
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Refresh')
    ?.trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('first.example.test')
  wrapper.unmount()
})
it('detects a saved application through the actual check API before presenting an authorization action', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await wrapper.get('.application-card').trigger('click')
  await flushPromises()
  expect(document.body.textContent).not.toContain('Authorize Agent')
  click('Check connection')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/check'))?.body).toEqual({
    expected_version: 1,
    replace_host_trust: false,
  })
  expect(document.body.textContent).toContain('Connection verified')
  expect(document.body.textContent).toContain('Authorize Agent')
  wrapper.unmount()
})
it('saves and checks an application with an existing credential without requiring another workspace choice', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await openCreate(wrapper)
  await field('Application name').setValue('node-99')
  await field('Host').setValue('node-99.internal')
  await field('SSH Account').setValue('ubuntu')
  click('Save and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/ssh-targets'))?.body).toMatchObject({
    name: 'node-99',
    host: 'node-99.internal',
    user: 'ubuntu',
    credential_ref: 'cred_shared',
    authentication: 'private_key',
    managed: true,
    host_key_sha256: '',
    connection_route: { proxy: null, jump_hosts: [] },
  })
  expect(fx.requests.some((r) => r.path.endsWith('/node-99/check'))).toBe(true)
  expect(wrapper.findAll('.application-card')).toHaveLength(2)
  wrapper.unmount()
})
it('preserves explicitly configured jump host routing when saving a SSH application', async () => {
  const fx = fixture()
  const wrapper = await overview()
  await openCreate(wrapper)
  await field('Application name').setValue('jump-app')
  await field('Host').setValue('target.internal')
  click('Add SSH jump (0/4)')
  await flushPromises()
  await field('Jump host').setValue('bastion.corp.net')
  await field('Jump user').setValue('bastion-user')
  await field('Jump credential ref').setValue('cred_shared')
  await field('Jump host key fingerprint').setValue('SHA256:known-bastion')
  click('Save and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/ssh-targets'))?.body.connection_route).toEqual({
    proxy: null,
    jump_hosts: [
      {
        endpoint: { host: 'bastion.corp.net', port: 22 },
        user: 'bastion-user',
        credential_ref: 'cred_shared',
        authentication: 'password',
        host_key_sha256: 'SHA256:known-bastion',
      },
    ],
  })
  wrapper.unmount()
})
it('keeps a failed Chinese-named draft and preserves password whitespace when creating its reusable credential', async () => {
  const fx = fixture()
  fx.failCheck(true)
  const wrapper = await overview()
  await openCreate(wrapper)
  await field('Application name').setValue('中文业务主机')
  await field('Host').setValue('private.internal')
  await field('Description').setValue('用于测试与部署')
  click('New credential')
  await flushPromises()
  await field('Type').setValue('password')
  await flushPromises()
  await field('Password').setValue(' whitespace-canary ')
  click('Save and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/credentials'))?.body).toMatchObject({
    kind: 'password',
    data: { password: ' whitespace-canary ' },
  })
  expect(fx.requests.find((r) => r.path.endsWith('/ssh-targets'))?.body).toMatchObject({
    name: '中文业务主机',
    description: '用于测试与部署',
    credential_ref: 'cred_new-password',
  })
  expect(document.body.textContent).toContain('authentication rejected')
  expect(document.body.textContent).not.toContain('Authorize Agent')
  expect(document.body.textContent).not.toContain('whitespace-canary')
  wrapper.unmount()
})
it('shows a pending editor change request to the owner and approves it through the decision endpoint', async () => {
  const fx = fixture()
  fx.addPendingProposal()
  const wrapper = await overview()
  expect(wrapper.text()).toContain('Change pending')
  await wrapper.get('.application-card').trigger('click')
  await flushPromises()
  expect(document.body.textContent).toContain('Connection change request')
  expect(document.body.textContent).toContain('new.example.test')
  expect(document.body.textContent).toContain('move host')
  click('Approve and check')
  await flushPromises()
  expect(fx.requests.find((r) => r.path.endsWith('/approve'))?.body).toEqual({})
  expect(wrapper.text()).toContain('Connection change approved')
  expect(document.body.textContent).toContain('authentication rejected')
  expect(document.body.textContent).toContain('new.example.test')
  wrapper.unmount()
})
