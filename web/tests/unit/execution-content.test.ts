import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import ExecutionContent from '../../src/features/usage/ExecutionContent.vue'

afterEach(() => vi.unstubAllGlobals())
it('shows captured input and output as text with truncation and expiration', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            content: {
              input: { text: '{"command":"echo hello"}', truncated: false },
              output: { text: '<script>alert(1)</script> hello', truncated: true },
              redacted: true,
              expires_at: 1792368000,
            },
          }),
          { status: 200 },
        ),
    ),
  )
  const wrapper = mount(ExecutionContent, { props: { slug: 'demo', invocationId: 'call-1' } })
  await flushPromises()
  expect(wrapper.text()).toContain('echo hello')
  expect(wrapper.text()).toContain('<script>alert(1)</script> hello')
  expect(wrapper.find('script').exists()).toBe(false)
  expect(wrapper.text()).toContain('Truncated')
  expect(wrapper.text()).toContain('Content expires at')
  wrapper.unmount()
})
it('clears prior content when another workspace denies access', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) =>
      path.includes('/other/')
        ? new Response(
            JSON.stringify({ error: { code: 'CAPABILITY_DENIED', message: 'restricted' } }),
            { status: 403 },
          )
        : new Response(
            JSON.stringify({
              content: {
                input: { text: 'private old command', truncated: false },
                output: null,
                redacted: true,
                expires_at: 1792368000,
              },
            }),
            { status: 200 },
          ),
    ),
  )
  const wrapper = mount(ExecutionContent, { props: { slug: 'demo', invocationId: 'call-1' } })
  await flushPromises()
  expect(wrapper.text()).toContain('private old command')
  await wrapper.setProps({ slug: 'other' })
  await flushPromises()
  expect(wrapper.text()).not.toContain('private old command')
  expect(wrapper.get('[role=alert]').text()).toContain('restricted access')
  wrapper.unmount()
})
