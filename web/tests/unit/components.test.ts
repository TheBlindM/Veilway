import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import BaseButton from '../../src/components/base/BaseButton.vue'
import BaseInput from '../../src/components/base/BaseInput.vue'
import BaseTextarea from '../../src/components/base/BaseTextarea.vue'
import BasePagination from '../../src/components/base/BasePagination.vue'
import BaseColorPicker from '../../src/components/base/BaseColorPicker.vue'
import BaseCheckbox from '../../src/components/base/BaseCheckbox.vue'
import BaseSwitch from '../../src/components/base/BaseSwitch.vue'
import BaseSegmented from '../../src/components/base/BaseSegmented.vue'
import BaseSkeleton from '../../src/components/base/BaseSkeleton.vue'
import BaseModal from '../../src/components/base/BaseModal.vue'

describe('accessible controls', () => {
  it('associates input labels, error descriptions and caller attributes without losing validation', async () => {
    const wrapper = mount(BaseInput, {
      props: {
        label: 'Account name',
        hint: 'Visible to admins',
        required: true,
      },
      attrs: { autocomplete: 'off', 'aria-describedby': 'external-help' },
    })
    const input = wrapper.get('input')
    expect(wrapper.get('label').attributes('for')).toBe(input.attributes('id'))
    expect(input.attributes('aria-describedby')).toContain('external-help')
    expect(input.attributes('autocomplete')).toBe('off')
    await wrapper.setProps({ error: 'Name is required' })
    expect(input.attributes('aria-invalid')).toBe('true')
    expect(wrapper.get('[role="alert"]').text()).toBe('Name is required')
    await input.setValue('Operations')
    expect(wrapper.emitted('update:modelValue')?.at(-1)).toEqual(['Operations'])
  })

  it('exposes multiline validation and disables controls during submission', async () => {
    const field = mount(BaseTextarea, {
      props: { label: 'Notes', error: 'Too long' },
      attrs: { disabled: true },
    })
    expect(field.get('textarea').attributes('disabled')).toBeDefined()
    expect(field.get('textarea').attributes('aria-describedby')).toBe(
      field.get('[role="alert"]').attributes('id'),
    )
    const button = mount(BaseButton, {
      props: { loading: true },
      slots: { default: 'Save' },
    })
    await button.trigger('click')
    expect(button.attributes('aria-busy')).toBe('true')
    expect(button.emitted('click')).toBeUndefined()
  })

  it('reports switch and mixed checkbox state and preserves disabled semantics', async () => {
    const toggle = mount(BaseSwitch, {
      props: { label: 'Notifications', disabled: true },
    })
    await toggle.get('button').trigger('click')
    expect(toggle.emitted('update:modelValue')).toBeUndefined()
    await toggle.setProps({ disabled: false })
    await toggle.get('button').trigger('click')
    expect(toggle.emitted('update:modelValue')).toEqual([[true]])
    const check = mount(BaseCheckbox, {
      props: { label: 'Select all', indeterminate: true },
    })
    expect(check.get('input').element.indeterminate).toBe(true)
    expect(check.get('input').attributes('aria-checked')).toBe('mixed')
    await check.get('input').setValue(true)
    expect(check.emitted('update:modelValue')).toEqual([[true]])
  })

  it('uses native radios with a shared group name and individual disabled state', async () => {
    const wrapper = mount(BaseSegmented, {
      props: {
        modelValue: 'a',
        label: 'View',
        options: [
          { value: 'a', label: 'First' },
          { value: 'b', label: 'Second' },
          { value: 'c', label: 'Locked', disabled: true },
        ],
      },
    })
    const radios = wrapper.findAll('input')
    expect(new Set(radios.map((r) => r.attributes('name'))).size).toBe(1)
    expect(radios[2].attributes('disabled')).toBeDefined()
    await radios[1].setValue(true)
    expect(wrapper.emitted('update:modelValue')).toEqual([['b']])
  })

  it('prevents page navigation outside the result range and while loading', async () => {
    const wrapper = mount(BasePagination, {
      props: { page: 1, total: 25, pageSize: 20 },
    })
    expect(wrapper.get('[aria-label="Previous page"]').attributes('disabled')).toBeDefined()
    await wrapper.get('[aria-label="Next page"]').trigger('click')
    expect(wrapper.emitted('update:page')).toEqual([[2]])
    await wrapper.setProps({ page: 2 })
    expect(wrapper.get('[aria-label="Next page"]').attributes('disabled')).toBeDefined()
    await wrapper.setProps({ loading: true })
    expect(wrapper.get('[aria-label="Previous page"]').attributes('disabled')).toBeDefined()
    await wrapper.setProps({ total: 0 })
    expect(wrapper.text()).toContain('No results')
  })

  it('never emits invalid color text and explains how to correct it', async () => {
    const wrapper = mount(BaseColorPicker, {
      props: { label: 'Accent', modelValue: '#123456' },
    })
    const text = wrapper.get('input:not([type="color"])')
    await text.setValue('#zzzzzz')
    expect(text.attributes('aria-invalid')).toBe('true')
    expect(wrapper.emitted('update:modelValue')).toBeUndefined()
    await text.setValue('#ABCDEF')
    expect(wrapper.emitted('update:modelValue')).toEqual([['#abcdef']])
  })

  it('scrolls the dialog body rather than the dialog frame', () => {
    const wrapper = mount(BaseModal, {
      props: { open: false, title: 'Access details', description: 'Review the selection.' },
      slots: { default: '<p>Content</p>', footer: '<button>Done</button>' },
      global: { stubs: { teleport: true } },
    })
    // A scroll container on <dialog> itself puts its scrollbar over the title
    // and the footer actions, so only the body may scroll.
    const dialog = wrapper.get('dialog')
    expect(dialog.classes()).toContain('overflow-hidden')
    expect(dialog.classes()).not.toContain('overflow-y-auto')
    expect(dialog.classes()).toContain('flex-col')
    const body = wrapper.get('header + div')
    expect(body.classes()).toContain('overflow-y-auto')
    expect(body.classes()).toContain('min-h-0')
    expect(wrapper.get('header').classes()).toContain('flex-none')
    expect(wrapper.get('footer').classes()).toContain('flex-none')
  })

  it('hands scrolling to nested lists when the body scroll is turned off', () => {
    const wrapper = mount(BaseModal, {
      props: { open: false, title: 'Access details', scrollBody: false },
      slots: { default: '<ul class="min-h-0 overflow-y-auto"><li>Session</li></ul>' },
      global: { stubs: { teleport: true } },
    })
    const body = wrapper.get('header + div')
    expect(body.classes()).toContain('overflow-hidden')
    expect(body.classes()).toContain('flex-col')
    expect(body.classes()).not.toContain('overflow-y-auto')
    expect(wrapper.get('ul').classes()).toContain('overflow-y-auto')
  })

  it('provides a loading status without exposing decorative skeleton lines', () => {
    const wrapper = mount(BaseSkeleton, {
      props: { label: 'Loading workspaces', lines: 3 },
    })
    expect(wrapper.attributes('role')).toBe('status')
    expect(wrapper.text()).toBe('Loading workspaces')
    expect(wrapper.findAll('[aria-hidden="true"]')).toHaveLength(3)
  })
})
