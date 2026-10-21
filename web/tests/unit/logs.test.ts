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
            }
          : path.endsWith('/content')
            ? { content: null }
            : path.endsWith('/configuration-events')
              ? { events: [] }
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
