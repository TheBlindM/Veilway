import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import UsagePage from '../../src/features/usage/UsagePage.vue'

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
})

it('pages audit events and sends search and status filters to the server', async () => {
  const requests: URL[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      const url = new URL(path, 'http://localhost')
      requests.push(url)
      const offset = Number(url.searchParams.get('offset') ?? 0)
      const count = Math.max(0, Math.min(50, 120 - offset))
      const events = Array.from({ length: count }, (_, index) => {
        const id = offset + index
        return {
          id: `execution-${id}`,
          agent_id: 'agent-1',
          session_id: 'session-1',
          tool_name: 'applications.invoke',
          contract_version: 1,
          capability_id: null,
          decision_allow: true,
          mcp_request_id: null,
          status: 'success',
          error_code: null,
          connector_ref: 'ssh',
          implementation: null,
          latency_ms: 10,
          bytes_in: 1,
          bytes_out: 1,
          occurred_at: '2026-10-15T02:00:00Z',
          context: null,
        }
      })
      return new Response(JSON.stringify({ events, total: 120 }), { status: 200 })
    }),
  )
  const wrapper = mount(UsagePage, {
    props: { slug: 'demo' },
    global: { stubs: { RouterLink: true } },
  })
  await flushPromises()
  expect(requests[0].searchParams.get('limit')).toBe('50')
  expect(requests[0].searchParams.get('offset')).toBe('0')
  expect(wrapper.text()).toContain('Page 1 of 3 · 120 results')

  await wrapper.get('[aria-label="Next page"]').trigger('click')
  await flushPromises()
  expect(requests[requests.length - 1].searchParams.get('offset')).toBe('50')
  expect(wrapper.text()).toContain('Page 2 of 3')

  await wrapper.get('input').setValue('ssh')
  await new Promise((resolve) => setTimeout(resolve, 350))
  await flushPromises()
  expect(requests[requests.length - 1].searchParams.get('q')).toBe('ssh')
  expect(requests[requests.length - 1].searchParams.get('offset')).toBe('0')

  const denied = wrapper.findAll('button').find((button) => button.text() === 'Denied')
  expect(denied).toBeDefined()
  await denied!.trigger('click')
  await flushPromises()
  expect(requests[requests.length - 1].searchParams.get('status')).toBe('denied')
  expect(requests[requests.length - 1].searchParams.get('q')).toBe('ssh')
  wrapper.unmount()
})
