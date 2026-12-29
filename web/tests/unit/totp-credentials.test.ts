import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { parseTotpMaterial } from '../../src/lib/credential-totp'
import CredentialEditorModal from '../../src/features/workspaces/CredentialEditorModal.vue'
import CredentialsCard from '../../src/features/workspaces/CredentialsCard.vue'
import ApplicationForm from '../../src/features/applications/ApplicationForm.vue'
import ApplicationShareModal from '../../src/features/applications/ApplicationShareModal.vue'
import SshChallengePanel from '../../src/features/ssh/SshChallengePanel.vue'
import { clearWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import {
  clearSession,
  establishLocalSession,
  type ApplicationDetail,
  type ApplicationTypeView,
  type CredentialSummary,
  type SshChallenge,
} from '../../src/lib/api'

enableAutoUnmount(afterEach)

const fingerprint = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const json = (body: unknown, status = 200) =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const sshTotpType: ApplicationTypeView = {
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
        totp_mode: {
          type: 'string',
          enum: ['auto', 'confirm', 'manual'],
          default: 'auto',
          title: 'TOTP submission mode',
        },
        totp_prompt_pattern: {
          type: 'string',
          title: 'Custom OTP prompt match (optional)',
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
      {
        alias: 'totp',
        display_name: 'TOTP credential (optional)',
        accepted_kinds: ['totp'],
        required: false,
      },
    ],
    network_slots: [],
    operations: [],
    ui: {
      field_order: [
        'host',
        'port',
        'user',
        'totp_mode',
        'totp_prompt_pattern',
        'interactive_auth',
        'interactive_timeout_seconds',
      ],
    },
  },
}

beforeEach(() => {
  clearWorkspaces()
  rememberWorkspace({
    id: 'w-personal',
    slug: 'ws-user-1',
    display_name: 'Personal',
    role: 'owner',
  })
  rememberWorkspace({ id: 'w-team', slug: 'team-ops', display_name: 'Team Ops', role: 'owner' })
  establishLocalSession('fixture-csrf', { id: 'user-1', subject: 'user-1' })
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
})

describe('parseTotpMaterial', () => {
  it('parses otpauth://totp URIs and normalizes Base32 keys while rejecting invalid parameters', () => {
    const parsed = parseTotpMaterial({
      raw: 'otpauth://totp/Bastion:alice%40corp?secret=gezd-gnbv%20gy3t%20qojq&algorithm=sha256&digits=8&period=60&issuer=Bastion',
    })
    expect(parsed).toEqual({
      secret: 'GEZDGNBVGY3TQOJQ',
      algorithm: 'SHA256',
      digits: 8,
      period: 60,
      issuer: 'Bastion',
      label: 'Bastion:alice@corp',
    })

    expect(
      parseTotpMaterial({
        raw: 'gezd gnbv-gy3t qojq geza====',
        algorithm: 'SHA512',
        digits: 7,
        period: 45,
      }),
    ).toEqual({
      secret: 'GEZDGNBVGY3TQOJQGEZA',
      algorithm: 'SHA512',
      digits: 7,
      period: 45,
    })

    expect(() =>
      parseTotpMaterial({ raw: 'otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1' }),
    ).toThrow(/totp/i)
    expect(() => parseTotpMaterial({ raw: 'JBSWY3DPEHPK3PXP', period: 10 })).toThrow(/15 and 120/i)
    expect(() => parseTotpMaterial({ raw: 'JBSWY3DPEHPK3PXP', digits: 9 })).toThrow(/6, 7, or 8/i)
    // Non-zero trailing Base32 bits (`GEZDGNBVGY3TQOJQGEZD====` has non-zero low 4 bits on trailing `D`):
    expect(() => parseTotpMaterial({ raw: 'GEZDGNBVGY3TQOJQGEZD====' })).toThrow(/Base32/i)
    expect(() => parseTotpMaterial({ raw: 'GEZDGNBVGY======' })).toThrow(/16 and 205/i)
  })
})

describe('TOTP credentials UI and owner-only code viewer', () => {
  it('creates a TOTP credential from otpauth:// and exposes Show code only for active direct-owner credentials', async () => {
    const created: CredentialSummary = {
      id: 'cred-totp-1',
      material_owner_id: 'user-1',
      name: 'JumpServer:ops',
      kind: 'totp',
      description: null,
      enabled: true,
      referenced_count: 1,
      created_by: 'user:user-1',
      created_at: '2026-12-29T00:00:00Z',
      updated_at: '2026-12-29T00:00:00Z',
    }
    const disabledTotp: CredentialSummary = {
      ...created,
      id: 'cred-totp-disabled',
      name: 'Disabled TOTP',
      enabled: false,
    }
    const otherOwnerTotp: CredentialSummary = {
      ...created,
      id: 'cred-totp-other',
      material_owner_id: 'user-2',
      created_by: 'user:user-2',
      name: 'Other Owner TOTP',
    }

    let postedCredentialBody: Record<string, unknown> | null = null
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && init?.method === 'POST') {
        postedCredentialBody = JSON.parse(String(init.body))
        return json(created, 201)
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/credentials' &&
        (!init?.method || init.method === 'GET')
      ) {
        return json([created, disabledTotp, otherOwnerTotp])
      }
      if (url === '/api/v1/workspaces/ws-user-1/members') {
        return json([])
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/credentials/cred-totp-1/totp-code' &&
        init?.method === 'POST'
      ) {
        return json({
          code: '492817',
          period: 30,
          expires_at: Math.floor(Date.now() / 1000) + 25,
        })
      }
      throw new Error(`unexpected fetch: ${init?.method ?? 'GET'} ${url}`)
    })

    const modal = mount(CredentialEditorModal, {
      props: {
        modelValue: true,
        slug: 'ws-user-1',
      },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    const totpRadio = modal.find('input[type="radio"][value="totp"]')
    expect(totpRadio.exists()).toBe(true)
    await totpRadio.setValue()

    const secretInput = modal.find('[data-totp-secret]')
    await secretInput.setValue(
      'otpauth://totp/JumpServer:ops?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60',
    )
    await modal.find('form').trigger('submit')
    await flushPromises()

    expect(postedCredentialBody).toEqual({
      name: 'JumpServer:ops',
      kind: 'totp',
      data: {
        type: 'totp',
        secret: 'GEZDGNBVGY3TQOJQ',
        algorithm: 'SHA256',
        digits: 8,
        period: 60,
      },
    })

    const card = mount(CredentialsCard, {
      props: { slug: 'ws-user-1' },
    })
    await flushPromises()

    // Only the 1 active direct-owner TOTP credential renders `data-totp-reveal`!
    const revealButtons = card.findAll('[data-totp-reveal]')
    expect(revealButtons).toHaveLength(1)
    await revealButtons[0]!.trigger('click')
    await flushPromises()

    expect(card.find('[data-totp-code]').text()).toBe('492817')
  })
})

describe('SSH TOTP application binding, confirm challenge, and Shared Space risk confirmation', () => {
  it('binds inline TOTP on ssh-tunnel with ssh_reuse=true and confirms auto-TOTP sharing modal', async () => {
    let createAppPayload: Record<string, unknown> | null = null
    const shareCalls: Array<Record<string, unknown>> = []

    const savedApp: ApplicationDetail = {
      id: 'app-totp-1',
      name: 'koko-prod',
      type_id: 'ssh-tunnel',
      config_schema_version: 1,
      config: {
        host: '10.0.0.12',
        port: 2222,
        user: 'jms_ops',
        host_key_sha256: fingerprint,
        authentication: 'password',
        totp_mode: 'auto',
        totp_prompt_pattern: 'CorpOTP',
        ssh_reuse: true,
      },
      credential_bindings: {
        primary: { credential_ref: 'cred_pw1', kind: 'password', inline: true },
        totp: { credential_ref: 'cred_totp1', kind: 'totp', inline: true },
      },
      network_bindings: { database: { transport: 'tcp', host: '10.0.0.12', port: 2222 } },
      operations: ['ssh.connect'],
      policy: { enabled: true, max_duration_seconds: 30 },
      config_version: 1,
      connection_state: {
        state: 'connected',
        checked_config_version: 1,
        checked_at: '2026-12-29T00:00:00Z',
      },
      owner_user_id: 'user-1',
      created_at: '2026-12-29T00:00:00Z',
      updated_at: '2026-12-29T00:00:00Z',
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      if (url === '/api/v1/workspaces/ws-user-1/credentials') return json([])
      if (url === '/api/v1/workspaces/ws-user-1/applications/ssh-host-key') {
        return json({ fingerprint })
      }
      if (url === '/api/v1/workspaces/ws-user-1/applications' && init?.method === 'POST') {
        createAppPayload = JSON.parse(String(init.body))
        return json(savedApp, 201)
      }
      if (url === '/api/v1/workspaces/ws-user-1/applications/app-totp-1/shares') {
        return json([])
      }
      if (url === '/api/v1/workspaces') {
        return json([
          { id: 'w-personal', slug: 'ws-user-1', display_name: 'Personal', role: 'owner' },
          { id: 'w-team', slug: 'team-ops', display_name: 'Team Ops', role: 'owner' },
        ])
      }
      if (
        url === '/api/v1/workspaces/team-ops/applications/app-totp-1/shares' &&
        init?.method === 'POST'
      ) {
        const parsed = JSON.parse(String(init.body || '{}'))
        shareCalls.push(parsed)
        if (!parsed.confirm_auto_totp_share) {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'Confirmation required',
                details: { reason: 'auto_totp_share_confirmation_required' },
              },
            },
            409,
          )
        }
        return json(
          {
            id: 'share-1',
            application_id: 'app-totp-1',
            workspace_id: 'w-team',
            shared_by_user_id: 'user-1',
            created_at: '2026-12-29T00:00:00Z',
            updated_at: '2026-12-29T00:00:00Z',
          },
          201,
        )
      }
      throw new Error(`unexpected fetch: ${init?.method ?? 'GET'} ${url}`)
    })

    const form = mount(ApplicationForm, {
      props: {
        workspace: { id: 'w-personal', slug: 'ws-user-1', display_name: 'Personal', role: 'owner' },
        type: sshTotpType,
      },
    })
    await flushPromises()

    await form.find('[data-config-field="host"]').setValue('10.0.0.12')
    await form.find('[data-config-field="port"]').setValue('2222')
    await form.find('[data-config-field="user"]').setValue('jms_ops')
    await form.find('[data-credential-slot="primary"] [data-inline-password]').setValue('pw-123')

    // Before entering TOTP secret, `totp_mode` is hidden.
    expect(form.find('[data-config-field="totp_mode"]').exists()).toBe(false)

    await form.find('[data-credential-slot="totp"] [data-totp-secret]').setValue('GEZDGNBVGY3TQOJQ')
    await flushPromises()

    // Once TOTP is bound, `totp_mode` & `totp_prompt_pattern` appear and `ssh_reuse` auto-defaults to true!
    expect(form.find('[data-config-field="totp_mode"]').exists()).toBe(true)
    await form.find('[data-config-field="totp_prompt_pattern"]').setValue('CorpOTP')
    await form.find('form').trigger('submit')
    await flushPromises()

    expect(createAppPayload).toBeTruthy()
    expect((createAppPayload!.config as Record<string, unknown>).ssh_reuse).toBe(true)
    expect((createAppPayload!.config as Record<string, unknown>).totp_mode).toBe('auto')
    expect((createAppPayload!.config as Record<string, unknown>).totp_prompt_pattern).toBe(
      'CorpOTP',
    )
    expect((createAppPayload!.inline_credentials as Record<string, unknown>).totp).toEqual({
      type: 'totp',
      secret: 'GEZDGNBVGY3TQOJQ',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    })

    // Now share `app-totp-1` into `team-ops`: first attempt receives 409 and opens risk confirmation modal!
    const shareModal = mount(ApplicationShareModal, {
      props: {
        modelValue: true,
        workspace: { id: 'w-personal', slug: 'ws-user-1', display_name: 'Personal', role: 'owner' },
        application: {
          id: 'app-totp-1',
          name: 'koko-prod',
          type_id: 'ssh-tunnel',
          operations: ['ssh.connect'],
          policy: { enabled: true, max_duration_seconds: 30 },
        },
      },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    await shareModal.findComponent({ name: 'BaseSelect' }).vm.$emit('update:modelValue', 'team-ops')
    const shareBtn = shareModal
      .findAll('button')
      .find((b) => b.text() === 'Share' || b.text() === '共享')
    await shareBtn!.trigger('click')
    await flushPromises()

    expect(shareCalls).toEqual([{}])
    const confirmShareBtn = shareModal.find('[data-confirm-auto-totp-share]')
    expect(confirmShareBtn.exists()).toBe(true)
    await confirmShareBtn.trigger('click')
    await flushPromises()

    expect(shareCalls).toEqual([{}, { confirm_auto_totp_share: true }])
  })

  it('submits confirm-totp in SshChallengePanel when challenge.confirm_totp is true', async () => {
    let confirmedRound: number | null = null
    let status: SshChallenge['status'] = 'waiting'
    const cid = '22222222-3333-4444-5555-666666666666'

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      if (
        url === `/api/v1/account/ssh-challenges/${cid}` &&
        (!init?.method || init.method === 'GET')
      ) {
        const challenge: SshChallenge = {
          id: cid,
          connection_id: cid,
          purpose: 'connection',
          status,
          application_id: 'app-totp-1',
          application_name: 'koko-prod',
          config_version: 1,
          host: '10.0.0.12',
          port: 2222,
          user: 'jms_ops',
          host_key_sha256: fingerprint,
          round: 2,
          expires_at: Math.floor(Date.now() / 1000) + 60,
          prompts: [{ text: 'Verification code: ', echo: false }],
          confirm_totp: status === 'waiting',
        }
        return json(challenge)
      }
      if (url === `/api/v1/account/ssh-challenges/${cid}/confirm-totp` && init?.method === 'POST') {
        confirmedRound = JSON.parse(String(init.body)).round
        status = 'succeeded'
        return json(null, 204)
      }
      throw new Error(`unexpected fetch: ${init?.method ?? 'GET'} ${url}`)
    })

    const panel = mount(SshChallengePanel, { props: { id: cid } })
    await flushPromises()

    const btn = panel.find('[data-confirm-totp]')
    expect(btn.exists()).toBe(true)
    await btn.trigger('click')
    await flushPromises()

    expect(confirmedRound).toBe(2)
  })
})
