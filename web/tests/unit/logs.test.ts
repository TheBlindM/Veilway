import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})

it('shows recorded Agent execution facts and opens trace details without inventing missing history', async () => {
  const recorded = {
    id: 'execution-1',
    agent_id: 'agent-1',
    session_id: 'session-1',
    tool_name: 'applications.invoke',
    contract_version: 2,
    capability_id: 'grant-1',
    decision_allow: true,
    mcp_request_id: 'request-1',
    status: 'success',
    error_code: null,
    connector_ref: 'ssh',
    implementation: {
      kind: 'core',
      id: 'ssh',
      version: '1.2.3',
      artifact_digest: 'sha256:fixture',
      signer_key_id: null,
    },
    latency_ms: 42,
    bytes_in: 148,
    bytes_out: 564,
    occurred_at: '2026-10-15T02:00:00Z',
    context: {
      user_id: 'user-1',
      user_name: 'Alice',
      device_name: 'Development Mac',
      runtime_session_id: 'runtime-1',
      client_type: 'workbuddy',
      application_id: 'app-1',
      application_name: 'Staging SSH',
      operation: 'ssh.exec',
    },
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      const value = path.endsWith('/workspaces')
        ? [{ id: 'ws-1', slug: 'demo', display_name: 'Demo', role: 'owner' }]
        : path.includes('/audit-events?')
          ? {
              events: [
                recorded,
                {
                  ...recorded,
                  id: 'execution-2',
                  tool_name: 'applications.list',
                  context: null,
                  implementation: null,
                },
              ],
              total: 2,
            }
          : path.endsWith('/content')
            ? { content: null }
            : path.includes('/configuration-events')
              ? { events: [], total: 0 }
              : null
      if (value === null) throw new Error('Unexpected request')
      return new Response(JSON.stringify(value), { status: 200 })
    }),
  )
  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Page = (await import('../../src/features/usage/ActivityPage.vue')).default
  const wrapper = mount(Page, { attachTo: document.body })
  await flushPromises()
  expect(wrapper.get('h1').text()).toBe('Logs')
  expect(wrapper.text()).toContain('Page 1 of 1 · 2 results')
  const row = wrapper.findAll('button').find((button) => button.text().includes('Staging SSH'))
  expect(row).toBeDefined()
  expect(row!.text()).toContain('Execute SSH command')
  expect(row!.text()).toContain('Alice')
  expect(row!.text()).toContain('WorkBuddy')
  expect(wrapper.find('ul').text()).not.toContain('Historical actor unavailable')
  await row!.trigger('click')
  await flushPromises()
  const details = document.querySelector('dialog[open]')
  expect(details).not.toBeNull()
  for (const fact of [
    'Development Mac',
    'ssh.exec',
    '42 ms',
    '148 B',
    '564 B',
    'runtime-1',
    'request-1',
    'grant-1',
    '1.2.3',
  ]) {
    expect(details!.textContent).toContain(fact)
  }
  expect(details!.textContent).toContain(
    'No execution content is available. It may predate logging, be disabled, or have expired.',
  )
  wrapper.unmount()
  workspace.clearWorkspaces()
})

it('pages execution logs by offset and paginates configuration logs independently', async () => {
  const auditEvent = (index: number) => ({
    id: `execution-${index}`,
    agent_id: 'agent-1',
    session_id: 'session-1',
    tool_name: 'applications.invoke',
    contract_version: 1,
    capability_id: null,
    decision_allow: true,
    mcp_request_id: null,
    status: 'success',
    error_code: null,
    connector_ref: null,
    implementation: null,
    latency_ms: 10,
    bytes_in: 1,
    bytes_out: 1,
    occurred_at: '2026-10-15T02:00:00Z',
    context: null,
  })
  const configurationEvent = (index: number) => ({
    id: `config-${index}`,
    action: 'ssh.checked',
    outcome: 'success',
    occurred_at: 1_700_000_000 + index,
    subject: 'alice',
  })
  const auditRequests: URL[] = []
  const configurationRequests: URL[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/workspaces'))
        return new Response(
          JSON.stringify([{ id: 'ws-1', slug: 'demo', display_name: 'Demo', role: 'owner' }]),
          { status: 200 },
        )
      const url = new URL(path, 'http://localhost')
      if (url.pathname.endsWith('/audit-events')) {
        auditRequests.push(url)
        const offset = Number(url.searchParams.get('offset'))
        const count = Math.max(0, Math.min(50, 120 - offset))
        return new Response(
          JSON.stringify({
            events: Array.from({ length: count }, (_, index) => auditEvent(offset + index)),
            total: 120,
          }),
          { status: 200 },
        )
      }
      if (url.pathname.endsWith('/configuration-events')) {
        configurationRequests.push(url)
        const offset = Number(url.searchParams.get('offset'))
        const count = Math.max(0, Math.min(20, 25 - offset))
        return new Response(
          JSON.stringify({
            events: Array.from({ length: count }, (_, index) => configurationEvent(offset + index)),
            total: 25,
          }),
          { status: 200 },
        )
      }
      throw new Error(`Unexpected request: ${path}`)
    }),
  )
  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Page = (await import('../../src/features/usage/ActivityPage.vue')).default
  const wrapper = mount(Page, { attachTo: document.body })
  await flushPromises()

  expect(auditRequests[0].searchParams.get('offset')).toBe('0')
  expect(configurationRequests[0].searchParams.get('offset')).toBe('0')
  expect(wrapper.text()).toContain('Page 1 of 3 · 120 results')
  expect(wrapper.text()).toContain('Page 1 of 2 · 25 results')

  const executionPager = wrapper.get('nav[aria-label="Execution logs pagination"]')
  await executionPager.get('[aria-label="Next page"]').trigger('click')
  await flushPromises()
  expect(auditRequests[auditRequests.length - 1].searchParams.get('offset')).toBe('50')
  expect(wrapper.text()).toContain('Page 2 of 3 · 120 results')
  // Paging the execution list must not reload the configuration list.
  expect(configurationRequests).toHaveLength(1)

  const configurationPager = wrapper.get('nav[aria-label="Configuration logs pagination"]')
  await configurationPager.get('[aria-label="Next page"]').trigger('click')
  await flushPromises()
  expect(configurationRequests[configurationRequests.length - 1].searchParams.get('offset')).toBe(
    '20',
  )
  expect(wrapper.text()).toContain('Page 2 of 2 · 25 results')

  wrapper.unmount()
  workspace.clearWorkspaces()
})

it('pairs trace UUIDs with human names, short copyable badges, and readable zh-CN explanations', async () => {
  const writeText = vi.fn(async () => undefined)
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText },
  })
  const invocationUuid = '01a27cd9-1c25-769d-aac9-3cfa58a85907'
  const deviceUuid = '01a27cd7-6b1e-7132-ba9b-654f478cb92f'
  const userUuid = '01a27cb6-a012-74a3-8663-da20aa521682'
  const tokenSessionUuid = '01a27cd7-6b33-71cf-876a-033b542d08b9'
  const runtimeUuid = '2377aad5-1314-4500-89cf-342602a48290'
  const capabilityUuid = '01a27cd7-6b20-76b4-a9c4-285f92e38693'

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/workspaces')) {
        return new Response(
          JSON.stringify([{ id: 'ws-1', slug: 'demo', display_name: 'Demo', role: 'owner' }]),
          { status: 200 },
        )
      }
      if (path.includes('/audit-events?')) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: invocationUuid,
                agent_id: deviceUuid,
                session_id: tokenSessionUuid,
                tool_name: 'applications.list',
                contract_version: 2,
                capability_id: capabilityUuid,
                decision_allow: true,
                mcp_request_id: '5',
                status: 'success',
                error_code: null,
                connector_ref: 'applications',
                implementation: null,
                latency_ms: 8,
                bytes_in: 384,
                bytes_out: 309,
                occurred_at: '2026-12-16T03:18:00Z',
                context: {
                  user_id: userUuid,
                  user_name: 'Benteli',
                  device_name: 'Benteli-Mac',
                  runtime_session_id: runtimeUuid,
                  client_type: 'mcp',
                  application_id: null,
                  application_name: null,
                  operation: null,
                },
              },
            ],
            total: 1,
          }),
          { status: 200 },
        )
      }
      if (path.includes('/configuration-events')) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: 'cfg-1',
                action: 'ssh.checked',
                outcome: 'success',
                occurred_at: 1_797_391_000,
                subject: userUuid,
              },
            ],
            total: 1,
          }),
          { status: 200 },
        )
      }
      if (path.includes('/connection-sessions')) {
        return new Response(JSON.stringify([]), { status: 200 })
      }
      throw new Error(`Unexpected request: ${path}`)
    }),
  )

  const i18n = await import('../../src/lib/i18n')
  i18n.setLocale('zh-CN')
  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Page = (await import('../../src/features/usage/ActivityPage.vue')).default
  const wrapper = mount(Page, { attachTo: document.body })
  await flushPromises()

  // Configuration log resolves known user UUID to display name instead of raw 36-char UUID
  expect(wrapper.text()).toContain('Benteli')
  expect(wrapper.text()).not.toContain(userUuid)

  const row = wrapper.findAll('button').find((button) => button.text().includes('获取应用列表'))
  expect(row).toBeDefined()
  await row!.trigger('click')
  await flushPromises()

  const dialog = document.querySelector('dialog[open]')!
  expect(dialog).not.toBeNull()
  const text = dialog.textContent || ''

  // Readable semantic labels and shortened IDs instead of raw 36-char UUID walls
  for (const readable of [
    '调用记录',
    '单次调用追踪编号',
    '01a27cd9…5907',
    '调用设备',
    'Benteli-Mac',
    '01a27cd7…b92f',
    '操作账号',
    '01a27cb6…1682',
    '客户端运行会话',
    'MCP 运行会话',
    '2377aad5…8290',
    '短期访问令牌',
    '短期 DPoP 授权令牌',
    '01a27cd7…08b9',
    '授权来源',
    '设备配对授权（Benteli-Mac）',
    '01a27cd7…8693',
    '当前连接第 #5 次请求',
    '内置应用目录',
    '应用目录与元数据查询不执行远端命令或 SQL，因此无执行正文。',
  ]) {
    expect(text).toContain(readable)
  }
  expect(text).not.toContain(deviceUuid)

  // Clicking a short ID pill copies the full 36-character UUID
  const deviceChip = Array.from(dialog.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('01a27cd7…b92f'),
  )
  expect(deviceChip).toBeDefined()
  deviceChip!.click()
  await flushPromises()
  expect(writeText).toHaveBeenCalledWith(deviceUuid)

  // Operators can still expand full IDs on demand
  const toggleBtn = Array.from(dialog.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('显示完整 ID'),
  )
  expect(toggleBtn).toBeDefined()
  toggleBtn!.click()
  await flushPromises()
  expect(dialog.textContent).toContain(deviceUuid)

  wrapper.unmount()
  workspace.clearWorkspaces()
  i18n.setLocale('en')
})

it('defaults Logs to All scopes when shared spaces exist, attributes rows with disambiguated scope names, and routes execution content to the owning scope', async () => {
  const corp1 = '019b2f4a-1111-7000-8000-000000001111'
  const corp2 = '019b2f4b-2222-7000-8000-000000002222'
  const contentRequests: string[] = []

  const personalExec = {
    id: 'exec-personal-1',
    agent_id: 'dev-1',
    session_id: 'sess-1',
    tool_name: 'applications.invoke',
    contract_version: 2,
    capability_id: null,
    decision_allow: true,
    mcp_request_id: '1',
    status: 'success',
    error_code: null,
    connector_ref: 'mysql',
    implementation: null,
    latency_ms: 12,
    bytes_in: 64,
    bytes_out: 128,
    occurred_at: '2026-12-16T05:00:00Z',
    context: {
      user_id: 'u-1',
      user_name: 'Alice',
      device_name: 'MacBook Pro',
      runtime_session_id: 'rt-1',
      client_type: 'codex',
      application_id: 'app-personal',
      application_name: 'Personal DB',
      operation: 'mysql.query',
    },
  }

  const corp1Exec = {
    ...personalExec,
    id: 'exec-corp1-1',
    occurred_at: '2026-12-16T05:10:00Z',
    context: {
      ...personalExec.context,
      user_id: 'u-2',
      user_name: 'Bob',
      application_id: 'app-corp',
      application_name: 'Corp Bastion',
      operation: 'ssh.exec',
    },
  }

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path === '/api/v1/workspaces') {
        return new Response(
          JSON.stringify([
            { id: 'w-personal', slug: 'ws-u1', display_name: 'Personal', role: 'owner' },
            { id: corp1, slug: corp1, display_name: '公司', role: 'owner' },
            { id: corp2, slug: corp2, display_name: '公司', role: 'member' },
          ]),
          { status: 200 },
        )
      }
      if (path.startsWith('/api/v1/workspaces/ws-u1/audit-events?')) {
        return new Response(JSON.stringify({ events: [personalExec], total: 1 }), { status: 200 })
      }
      if (path.startsWith(`/api/v1/workspaces/${corp1}/audit-events?`)) {
        return new Response(JSON.stringify({ events: [corp1Exec], total: 1 }), { status: 200 })
      }
      if (path.startsWith(`/api/v1/workspaces/${corp2}/audit-events?`)) {
        return new Response(JSON.stringify({ events: [], total: 0 }), { status: 200 })
      }
      if (path.endsWith('/content')) {
        contentRequests.push(path)
        return new Response(JSON.stringify({ content: null }), { status: 200 })
      }
      if (path.startsWith('/api/v1/workspaces/ws-u1/configuration-events')) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: 'cfg-personal',
                action: 'ssh.checked',
                outcome: 'success',
                occurred_at: 1_797_400_000,
                subject: 'Alice',
              },
            ],
            total: 1,
          }),
          { status: 200 },
        )
      }
      if (path.startsWith(`/api/v1/workspaces/${corp1}/configuration-events`)) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: 'cfg-corp1',
                action: 'ssh.checked',
                outcome: 'success',
                occurred_at: 1_797_400_600,
                subject: 'Bob',
              },
            ],
            total: 1,
          }),
          { status: 200 },
        )
      }
      if (path.startsWith(`/api/v1/workspaces/${corp2}/configuration-events`)) {
        return new Response(JSON.stringify({ events: [], total: 0 }), { status: 200 })
      }
      if (path.includes('/connection-sessions?')) {
        return new Response(JSON.stringify([]), { status: 200 })
      }
      throw new Error(`Unexpected request: ${path}`)
    }),
  )

  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Page = (await import('../../src/features/usage/ActivityPage.vue')).default
  const wrapper = mount(Page, {
    attachTo: document.body,
    global: { stubs: { RouterLink: true } },
  })
  await flushPromises()

  // Defaults to All scopes
  const scopeTrigger = wrapper.get('button[aria-label="Scope"]')
  expect(scopeTrigger.text()).toContain('All scopes')

  // Execution logs merge chronologically across scopes and disambiguate duplicate shared space names
  expect(wrapper.text()).toContain('Page 1 of 1 · 2 results')
  const corpExecRow = wrapper.findAll('button').find((btn) => btn.text().includes('Corp Bastion'))!
  expect(corpExecRow.text()).toContain('公司 · 019b2f4a…1111')
  const personalExecRow = wrapper
    .findAll('button')
    .find((btn) => btn.text().includes('Personal DB'))!
  expect(personalExecRow.text()).toContain('Personal')

  // Configuration logs also merge across scopes and display scope attribution
  const configSection = wrapper
    .findAll('section')
    .find((sec) => sec.text().includes('Configuration and connection logs'))!
  expect(configSection.text()).toContain('Bob · 公司 · 019b2f4a…1111')
  expect(configSection.text()).toContain('Alice · Personal')

  // Clicking Corp Bastion execution row fetches execution content from corp1's workspace
  await corpExecRow.trigger('click')
  await flushPromises()
  expect(contentRequests).toEqual([`/api/v1/workspaces/${corp1}/audit-events/exec-corp1-1/content`])

  // Switch header Scope selector to single scope corp1 -> hides redundant scope attribution on rows
  const closeBtn = Array.from(document.querySelectorAll('dialog[open] button')).find(
    (btn) => btn.textContent?.trim() === 'Close',
  )!
  ;(closeBtn as HTMLElement).click()
  await flushPromises()

  await scopeTrigger.trigger('click')
  const corp1Option = wrapper
    .findAll('[role="option"]')
    .find((opt) => opt.text().includes('019b2f4a…1111'))!
  await corp1Option.trigger('click')
  await flushPromises()

  const singleExecRow = wrapper
    .findAll('button')
    .find((btn) => btn.text().includes('Corp Bastion'))!
  expect(singleExecRow.text()).not.toContain('公司')
  const singleConfigSection = wrapper
    .findAll('section')
    .find((sec) => sec.text().includes('Configuration and connection logs'))!
  expect(singleConfigSection.text()).not.toContain('公司')

  wrapper.unmount()

  // Respects explicit ?scope=<slug>&application=<id> navigation from Overview or Applications
  const { createMemoryHistory, createRouter } = await import('vue-router')
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/activity', component: Page }],
  })
  await router.push({ path: '/activity', query: { scope: corp1, application: 'app-corp' } })
  const targeted = mount(Page, {
    attachTo: document.body,
    global: { plugins: [router] },
  })
  await flushPromises()
  expect(targeted.get('button[aria-label="Scope"]').text()).toContain('公司')
  expect(targeted.get('button[aria-label="Scope"]').text()).not.toContain('All scopes')

  // In-place route navigation (e.g. clicking sidebar Logs link clearing ?scope=) updates active scope
  await router.push('/activity')
  await flushPromises()
  expect(targeted.get('button[aria-label="Scope"]').text()).toContain('All scopes')

  targeted.unmount()
  workspace.clearWorkspaces()
})
