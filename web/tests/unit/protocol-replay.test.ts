import { afterEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { api } from '../../src/lib/api'
import ProtocolReplay from '../../src/features/usage/ProtocolReplay.vue'
import { displayContent } from '../../src/features/usage/protocol-replay'

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
})

function frame(index: number, stream: string, data: string) {
  return { id: 'content-1', index, stream, data: btoa(data), elapsed_ms: index * 500 }
}

const props = {
  scope: 'personal',
  session: 's-1',
  kind: 'http_request',
  content: { id: 'content-1', chunks: 2 },
}

it('loads the whole body only on demand, renders HTML as text and scrubs across both directions', async () => {
  const request = '<b>request</b>'
  const response = '{"answer":42}'
  const reader = vi
    .spyOn(api, 'getActivityContent')
    .mockResolvedValueOnce({ chunks: [frame(0, 'http_request', request)], next: 70 })
    .mockResolvedValueOnce({ chunks: [frame(1, 'http_response', response)], next: null })
  const wrapper = mount(ProtocolReplay, { props })
  expect(reader).not.toHaveBeenCalled()
  await wrapper.get('button').trigger('click')
  await flushPromises()
  expect(reader).toHaveBeenLastCalledWith(
    'personal',
    's-1',
    'content-1',
    70,
    expect.any(AbortSignal),
  )
  expect(wrapper.text()).toContain(request)
  expect(wrapper.find('b').exists()).toBe(false)
  expect(wrapper.text()).toContain(response)
  await wrapper.get('input').setValue('1')
  expect(wrapper.text()).not.toContain(response)
  await wrapper.get('input').setValue('2')
  expect(wrapper.text()).toContain(response)
  await wrapper.get('button').trigger('click')
  expect(wrapper.text()).not.toContain(request)
  wrapper.unmount()
})

it('reassembles split UTF-8, keeps stdout and stderr separate and shows exact binary bytes', async () => {
  vi.spyOn(api, 'getActivityContent').mockResolvedValueOnce({
    chunks: [
      frame(0, 'stdout', '\xe4\xbd'),
      frame(1, 'stderr', '\x00\xff'),
      frame(2, 'stdout', '\xa0\xe5\xa5\xbd'),
    ],
    next: null,
  })
  const wrapper = mount(ProtocolReplay, {
    props: { ...props, kind: 'ssh_exec', content: { ...props.content, chunks: 3, bytes: 8 } },
  })
  await wrapper.get('button').trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('你好')
  expect(wrapper.text()).toContain('00 ff')
  expect(wrapper.findAll('pre')).toHaveLength(2)
  wrapper.unmount()
})

it('does not display a partial response as a complete result', async () => {
  vi.spyOn(api, 'getActivityContent').mockResolvedValueOnce({
    chunks: [frame(0, 'http_response', 'partial')],
    next: null,
  })
  const wrapper = mount(ProtocolReplay, { props })
  await wrapper.get('button').trigger('click')
  await flushPromises()
  expect(wrapper.get('[role=alert]').text()).not.toContain('partial')
  expect(wrapper.find('pre').exists()).toBe(false)
  wrapper.unmount()
})

it('decodes RESP including arrays, nulls, replies with embedded CRLF and errors', () => {
  const data = new TextEncoder().encode('*3\r\n$4\r\na\r\nb\r\n$-1\r\n:123\r\n-ERR no value\r\n')
  const text = displayContent('redis', data)
  expect(text).toContain('a\\r\\nb')
  expect(text).toContain('null')
  expect(text).toContain('123')
  expect(text).toContain('ERR no value')
})

it('bounds the replay window and reauthorizes earlier segments instead of retaining them', async () => {
  const first = Array.from({ length: 512 }, (_, i) => frame(i, 'stdout', 'a'))
  const reader = vi
    .spyOn(api, 'getActivityContent')
    .mockResolvedValueOnce({ chunks: first, next: 123 })
    .mockResolvedValueOnce({ chunks: [frame(512, 'stdout', 'last')], next: null })
    .mockRejectedValueOnce(new Error('expired'))
  const wrapper = mount(ProtocolReplay, {
    props: { ...props, content: { id: 'content-1', chunks: 513, bytes: 516 } },
  })
  await wrapper.get('button').trigger('click')
  await flushPromises()
  expect(reader).toHaveBeenCalledTimes(1)
  expect(wrapper.text()).toContain('Download visible segment')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Next segment')!
    .trigger('click')
  await flushPromises()
  expect(wrapper.get('pre').text()).toBe('last')
  await wrapper
    .findAll('button')
    .find((b) => b.text() === 'Previous segment')!
    .trigger('click')
  await flushPromises()
  expect(reader).toHaveBeenCalledTimes(3)
  expect(wrapper.find('pre').exists()).toBe(false)
  expect(wrapper.find('[role=alert]').exists()).toBe(true)
  wrapper.unmount()
})

it.each([true, false])(
  'commits streamed exports only after all chunks verify (complete=%s)',
  async (complete) => {
    const file = { write: vi.fn(), close: vi.fn(), abort: vi.fn().mockResolvedValue(undefined) }
    vi.stubGlobal('showSaveFilePicker', async () => ({ createWritable: async () => file }))
    try {
      const first = Array.from({ length: 512 }, (_, i) =>
        frame(i, i === 0 ? 'stdout' : 'stderr', 'a'),
      )
      vi.spyOn(api, 'getActivityContent')
        .mockResolvedValueOnce({ chunks: first, next: 123 })
        .mockResolvedValueOnce({ chunks: first, next: 123 })
        .mockResolvedValueOnce({
          chunks: complete ? [frame(512, 'stdout', 'end')] : [],
          next: null,
        })
      const wrapper = mount(ProtocolReplay, {
        props: { ...props, content: { id: 'content-1', chunks: 513, bytes: 515 } },
      })
      await wrapper.get('button').trigger('click')
      await flushPromises()
      await wrapper
        .findAll('button')
        .find((b) => b.text() === 'Save entire stream')!
        .trigger('click')
      await flushPromises()
      expect(file.write).toHaveBeenCalledTimes(complete ? 2 : 1)
      expect(file.close).toHaveBeenCalledTimes(complete ? 1 : 0)
      expect(file.abort).toHaveBeenCalledTimes(complete ? 0 : 1)
      wrapper.unmount()
    } finally {
      vi.unstubAllGlobals()
    }
  },
)
