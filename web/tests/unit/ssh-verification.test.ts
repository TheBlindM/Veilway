import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent } from 'vue'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import SshVerificationPage from '../../src/features/ssh/SshVerificationPage.vue'
import SshCheckDialog from '../../src/features/ssh/SshCheckDialog.vue'
import ApplicationForm from '../../src/features/applications/ApplicationForm.vue'
import { useSshCheck } from '../../src/features/ssh/useSshCheck'
import { establishOidcSession } from '../../src/lib/auth-session'
import { clearWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import {
  clearSession,
  establishLocalSession,
  type ApplicationDetail,
  type ApplicationTypeView,
  type SshChallenge,
} from '../../src/lib/api'

enableAutoUnmount(afterEach)

const challengeId = '11111111-2222-3333-4444-555555555555'
const fingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

const sshInteractiveType: ApplicationTypeView = {
  type_id: 'ssh-tunnel',
  display_name: 'SSH (native connection)',
  declaration: {
    id: 'ssh-tunnel',
    display_name: 'SSH (native connection)',
    config_schema_version: 1,
    config_schema: {
      type: 'object',
      required: ['host', 'port', 'user'],
      properties: {
        host: { type: 'string', title: 'Host' },
        port: { type: 'integer', title: 'Port', default: 22 },
        user: { type: 'string', title: 'SSH user' },
        host_key_sha256: { type: 'string', title: 'SSH host key SHA256 fingerprint' },
        authentication: {
          type: 'string',
          enum: ['password', 'private_key', 'certificate'],
          default: 'private_key',
        },
        interactive_auth: {
          type: 'string',
          enum: ['off', 'if_requested', 'require_input'],
          default: 'off',
          title: 'SSH interactive authentication',
        },
        interactive_timeout_seconds: {
          type: 'integer',
          minimum: 15,
          maximum: 300,
          default: 120,
          title: 'Interactive verification timeout (seconds)',
        },
        ssh_reuse: {
          type: 'boolean',
          title: 'Reuse local SSH connection',
        },
      },
    },
    credential_slots: [
      {
        alias: 'primary',
        display_name: 'SSH login credential',
        accepted_kinds: ['password', 'keypair'],
        required: true,
      },
    ],
    network_slots: [],
    operations: [],
    ui: {
      field_order: ['host', 'port', 'user', 'interactive_auth', 'interactive_timeout_seconds'],
    },
  },
}

const json = (body: unknown, status = 200) =>
  new Response(status === 204 ? null : JSON.stringify(body), { status })

function makeChallenge(overrides: Partial<SshChallenge> = {}): SshChallenge {
  return {
    id: challengeId,
    connection_id: challengeId,
    purpose: 'connection',
    status: 'waiting',
    application_id: 'app-ssh-1',
    application_name: 'prod-pam-bastion',
    config_version: 3,
    host: '10.0.10.5',
    port: 22,
    user: 'ops',
    host_key_sha256: fingerprint,
    device_id: 'dev-123',
    device_name: 'OpsMacBook',
    agent: 'codex',
    round: 2,
    expires_at: Math.floor(Date.now() / 1000) + 90,
    name: 'PAM 2FA',
    instructions: 'Enter <script>alert(1)</script>\u0007 code',
    prompts: [
      { text: '', echo: false },
      { text: 'Verification code: ', echo: false },
    ],
    ...overrides,
  }
}

beforeEach(() => {
  clearWorkspaces()
  rememberWorkspace({ id: 'w1', slug: 'ws', display_name: 'Personal' })
  establishLocalSession('fixture-csrf')
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})

afterEach(() => {
  clearSession()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('SSH interactive verification console', () => {
  it.each(['local', 'oidc'] as const)(
    'lists, sanitizes, and answers pending challenges in %s mode without HTML injection',
    async (mode) => {
      if (mode === 'oidc') {
        establishOidcSession('fixture-csrf', {
          issuer: 'https://idp.example.test',
          subject: 'oidc-sub-alice',
          display_name: 'Alice',
        })
      } else {
        establishLocalSession('fixture-csrf', {
          id: 'user-1',
          subject: 'user-1',
          display_name: 'Alice',
        })
      }

      const answered: Array<{ round: number; answers: string[] }> = []
      let current = makeChallenge()
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: string, init?: RequestInit) => {
          if (input === '/api/v1/account/ssh-challenges') {
            return json({ challenges: [current] })
          }
          if (
            input === `/api/v1/account/ssh-challenges/${challengeId}` &&
            (!init?.method || init.method === 'GET')
          ) {
            return json(current)
          }
          if (
            input === `/api/v1/account/ssh-challenges/${challengeId}/answer` &&
            init?.method === 'POST'
          ) {
            const payload = JSON.parse(String(init.body))
            answered.push(payload)
            current = makeChallenge({ status: 'succeeded', prompts: [] })
            return json(null, 204)
          }
          throw new Error(`Unexpected fetch: ${init?.method ?? 'GET'} ${input}`)
        }),
      )

      const router = createRouter({
        history: createMemoryHistory(),
        routes: [{ path: '/ssh-verification', component: SshVerificationPage }],
      })
      await router.push(`/ssh-verification#connection=${challengeId}`)
      await router.isReady()

      const wrapper = mount(SshVerificationPage, {
        attachTo: document.body,
        global: { plugins: [router] },
      })
      await flushPromises()

      expect(wrapper.text()).toContain('prod-pam-bastion')
      expect(wrapper.text()).toContain('ops@10.0.10.5:22')
      expect(wrapper.text()).toContain(fingerprint)
      expect(wrapper.text()).toContain('OpsMacBook')
      expect(wrapper.text()).toContain('Coding Agent')
      expect(wrapper.text()).toContain('Codex')
      expect(wrapper.text()).toContain('SSH server questions · Round 2')
      // Raw HTML tags and BEL control characters are rendered strictly as escaped text, never DOM elements.
      expect(wrapper.find('script').exists()).toBe(false)
      expect(wrapper.text()).toContain('<script>alert(1)</script>')

      // Empty banner slot (index 0) renders no input and submits '', while non-empty slot (index 1) is masked.
      expect(wrapper.find('[data-ssh-answer="0"]').exists()).toBe(false)
      const answerInput = wrapper.get('[data-ssh-answer="1"]')
      expect(answerInput.attributes('type')).toBe('password')
      await answerInput.setValue('842913')
      await wrapper.get('form').trigger('submit')
      await flushPromises()

      expect(answered).toEqual([{ round: 2, answers: ['', '842913'] }])
      expect(wrapper.text()).toContain('SSH authentication succeeded.')
    },
  )

  it('polls interactive SSH checks and cancels active checks when aborted', async () => {
    vi.useFakeTimers()
    const cancelled: string[] = []
    let polls = 0

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string, init?: RequestInit) => {
        if (
          input === '/api/v1/workspaces/ws/applications/app-1/ssh-checks' &&
          init?.method === 'POST'
        ) {
          return json({ check_id: challengeId, status: 'pending', challenge_id: challengeId }, 202)
        }
        if (
          input === `/api/v1/workspaces/ws/applications/app-1/ssh-checks/${challengeId}` &&
          (!init?.method || init.method === 'GET')
        ) {
          polls += 1
          return json(
            polls >= 2
              ? { check_id: challengeId, status: 'succeeded' }
              : { check_id: challengeId, status: 'pending', challenge_id: challengeId },
          )
        }
        if (
          input === `/api/v1/workspaces/ws/applications/app-1/ssh-checks/${challengeId}` &&
          init?.method === 'DELETE'
        ) {
          cancelled.push(challengeId)
          return json(null, 204)
        }
        if (input === '/api/v1/workspaces/ws/applications/app-1') {
          return json({
            id: 'app-1',
            config_version: 2,
            connection_state: { state: 'connected', checked_config_version: 2 },
          })
        }
        if (input === `/api/v1/account/ssh-challenges/${challengeId}`) {
          return json(makeChallenge({ purpose: 'check' }))
        }
        throw new Error(`Unexpected fetch: ${init?.method ?? 'GET'} ${input}`)
      }),
    )

    let checkHook!: ReturnType<typeof useSshCheck>
    const Harness = defineComponent({
      components: { SshCheckDialog },
      setup() {
        checkHook = useSshCheck()
        return checkHook
      },
      template: '<SshCheckDialog :pending="pending" @cancel="cancelCheck" />',
    })
    const wrapper = mount(Harness, {
      attachTo: document.body,
      global: { stubs: { teleport: true } },
    })

    const promise = checkHook.checkConnection(
      'ws',
      'app-1',
      { interactive_auth: 'require_input' },
      2,
    )
    await flushPromises()
    expect(wrapper.text()).toContain('Verify SSH connection')

    await vi.advanceTimersByTimeAsync(1000)
    await flushPromises()
    await vi.advanceTimersByTimeAsync(1000)
    const detail = await promise
    expect(detail.connection_state.state).toBe('connected')
    expect(cancelled).toEqual([])

    // Start a second check and cancel mid-flight -> DELETE must be sent.
    polls = 0
    const second = checkHook.checkConnection('ws', 'app-1', { interactive_auth: 'if_requested' }, 2)
    await flushPromises()
    checkHook.cancelCheck()
    await expect(second).rejects.toThrow('Connection check cancelled.')
    expect(cancelled).toEqual([challengeId])
  })

  it('auto-defaults ssh_reuse to true when enabling interactive_auth while respecting manual overrides', async () => {
    const savedConfigs: Array<Record<string, unknown>> = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string, init?: RequestInit) => {
        if (!init?.method || init.method === 'GET') {
          if (input.includes('/ssh-checks/')) {
            return json({ check_id: challengeId, status: 'succeeded' })
          }
          if (input.endsWith('/applications/app-1')) {
            return json({
              id: 'app-1',
              config_version: 1,
              connection_state: { state: 'connected', checked_config_version: 1 },
            })
          }
          return json([{ id: 'cred-1', name: 'PAM Password', kind: 'password', enabled: true }])
        }
        const body = JSON.parse(String(init.body || '{}'))
        if (input.endsWith('/ssh-host-key')) return json({ fingerprint })
        if (input.endsWith('/applications')) {
          savedConfigs.push(body.config)
          return json({
            id: 'app-1',
            config_version: 1,
            connection_state: { state: 'draft' },
          })
        }
        if (input.endsWith('/ssh-checks')) {
          return json({ check_id: challengeId, status: 'succeeded' }, 202)
        }
        throw new Error(`Unexpected request: ${init.method} ${input}`)
      }),
    )

    const wrapper = mount(ApplicationForm, {
      attachTo: document.body,
      props: {
        workspace: { id: 'w1', slug: 'ws', display_name: 'Personal' },
        type: sshInteractiveType,
      },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    // Timeout is hidden while interactive_auth is 'off'.
    expect(wrapper.find('[data-config-field="interactive_timeout_seconds"]').exists()).toBe(false)

    // Switch interactive_auth -> 'require_input'.
    await wrapper
      .get('[data-config-field="interactive_auth"] [aria-haspopup="listbox"]')
      .trigger('click')
    const option = wrapper
      .findAll('[role="option"]')
      .find((el) => el.text().includes('Always require interactive verification'))!
    await option.trigger('click')
    await flushPromises()

    // Timeout input now appears with default 120, and ssh_reuse auto-enabled!
    const timeoutInput = wrapper.get('[data-config-field="interactive_timeout_seconds"]')
    expect((timeoutInput.element as HTMLInputElement).value).toBe('120')

    await wrapper.get('[data-application-name]').setValue('PAM Host')
    await wrapper.get('[data-config-field="host"]').setValue('10.0.1.9')
    await wrapper.get('[data-config-field="user"]').setValue('ubuntu')
    await wrapper
      .get('[data-credential-slot="primary"] [data-credential-mode="reusable"]')
      .trigger('click')
    await wrapper.get('[data-credential-slot="primary"] [aria-haspopup="listbox"]').trigger('click')
    await wrapper.get('[role="option"]').trigger('click')

    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(savedConfigs).toHaveLength(1)
    expect(savedConfigs[0]).toMatchObject({
      interactive_auth: 'require_input',
      interactive_timeout_seconds: 120,
      ssh_reuse: true,
    })

    // Explicitly toggling ssh_reuse off on an interactive SSH app persists ssh_reuse: false.
    await wrapper.get('[data-form-tab="capabilities"]').trigger('click')
    await wrapper.get('[role="switch"]').trigger('click')
    expect(wrapper.get('[role="switch"]').attributes('aria-checked')).toBe('false')

    // Hydrating an existing interactive SSH app whose config omitted ssh_reuse also defaults ssh_reuse to true.
    const existing: ApplicationDetail = {
      id: 'app-2',
      name: 'Existing Interactive SSH',
      type_id: 'ssh-tunnel',
      config_schema_version: 1,
      config: {
        host: '10.0.1.10',
        port: 22,
        user: 'ops',
        host_key_sha256: fingerprint,
        authentication: 'password',
        interactive_auth: 'if_requested',
      },
      credential_bindings: { primary: { credential_ref: 'cred_cred-1' } },
      network_bindings: {},
      operations: [],
      policy: { enabled: true, max_duration_seconds: 300 },
      config_version: 4,
      connection_state: {
        state: 'connected',
        checked_config_version: 4,
        checked_at: '2026-12-29T00:00:00Z',
      },
      created_at: '',
      updated_at: '',
    }
    const editWrapper = mount(ApplicationForm, {
      attachTo: document.body,
      props: {
        workspace: { id: 'w1', slug: 'ws', display_name: 'Personal' },
        type: sshInteractiveType,
        editing: existing,
      },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()
    await editWrapper.get('[data-form-tab="capabilities"]').trigger('click')
    const reuseSwitch = editWrapper.get('[role="switch"]')
    expect(reuseSwitch.attributes('aria-checked')).toBe('true')

    // Editing a previously UI-saved non-interactive SSH app (interactive_auth: 'off', ssh_reuse: false)
    // and switching interactive_auth on auto-flips ssh_reuse to true.
    const savedNonInteractive: ApplicationDetail = {
      ...existing,
      id: 'app-3',
      config: {
        ...existing.config,
        interactive_auth: 'off',
        ssh_reuse: false,
      },
    }
    const upgradeWrapper = mount(ApplicationForm, {
      attachTo: document.body,
      props: {
        workspace: { id: 'w1', slug: 'ws', display_name: 'Personal' },
        type: sshInteractiveType,
        editing: savedNonInteractive,
      },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()
    await upgradeWrapper
      .get('[data-config-field="interactive_auth"] [aria-haspopup="listbox"]')
      .trigger('click')
    await upgradeWrapper
      .findAll('[role="option"]')
      .find((el) => el.text().includes('Always require interactive verification'))!
      .trigger('click')
    await flushPromises()
    await upgradeWrapper.get('[data-form-tab="capabilities"]').trigger('click')
    expect(upgradeWrapper.get('[role="switch"]').attributes('aria-checked')).toBe('true')
  })
})
