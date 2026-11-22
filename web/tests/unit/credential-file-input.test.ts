import { flushPromises, mount } from '@vue/test-utils'
import { expect, it, vi } from 'vitest'
import CredentialFileInput from '../../src/features/workspaces/CredentialFileInput.vue'

function select(input: HTMLInputElement, text: () => Promise<string>) {
  Object.defineProperty(input, 'files', { configurable: true, value: [{ size: 128, text }] })
  input.dispatchEvent(new Event('change', { bubbles: true }))
}

it('loads private key contents and refuses a public key without replacing them', async () => {
  const wrapper = mount(CredentialFileInput, {
    props: { label: 'Load private key', privateKey: true },
  })
  const input = wrapper.get('input').element as HTMLInputElement
  const key = '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture'
  select(input, async () => key)
  await flushPromises()
  expect(wrapper.emitted('loaded')).toEqual([[key]])
  select(input, async () => 'ssh-ed25519 AAAAC3 fixture\n# extra public-key annotation')
  await flushPromises()
  expect(wrapper.get('[role="alert"]').text()).toMatch(/public key/)
  expect(wrapper.emitted('loaded')).toEqual([[key]])
  wrapper.unmount()
})

it('discards a pending read if the field is removed', async () => {
  let finish!: (value: string) => void
  const loaded = vi.fn()
  const wrapper = mount(CredentialFileInput, {
    props: { label: 'Load certificate', onLoaded: loaded },
  })
  select(
    wrapper.get('input').element as HTMLInputElement,
    () =>
      new Promise((resolve) => {
        finish = resolve
      }),
  )
  wrapper.unmount()
  finish('-----BEGIN CERTIFICATE-----\nfixture')
  await flushPromises()
  expect(loaded).not.toHaveBeenCalled()
})
