import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import CredentialEditorModal from '../../src/features/workspaces/CredentialEditorModal.vue'
import CredentialsCard from '../../src/features/workspaces/CredentialsCard.vue'
import ResourceSyncSourcesModal from '../../src/features/resource-sync/ResourceSyncSourcesModal.vue'
import ApplicationsPage from '../../src/features/applications/ApplicationsPage.vue'
import BaseSelect from '../../src/components/base/BaseSelect.vue'
import { clearWorkspaces, refreshWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import {
  clearSession,
  establishLocalSession,
  type ApplicationDetail,
  type ApplicationSummary,
  type ApplicationTypeView,
  type CredentialSummary,
  type ResourceSyncSource,
} from '../../src/lib/api'

enableAutoUnmount(afterEach)

const fingerprint = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'

const json = (body: unknown, status = 200) =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const personalSpace = {
  id: 'w-personal',
  slug: 'ws-user-1',
  display_name: 'Personal',
  role: 'owner' as const,
}

const teamSpace = {
  id: 'w-team',
  slug: 'team-ops',
  display_name: 'Team Ops',
  role: 'owner' as const,
}

const sshCred: CredentialSummary = {
  id: 'cred-ssh-1',
  material_owner_id: 'user-1',
  name: 'JumpServer KoKo Key',
  kind: 'keypair',
  description: null,
  enabled: true,
  referenced_count: 1,
  created_by: 'user:user-1',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
}

const totpCred: CredentialSummary = {
  id: 'cred-totp-1',
  material_owner_id: 'user-1',
  name: 'JumpServer TOTP',
  kind: 'totp',
  description: null,
  enabled: true,
  referenced_count: 1,
  created_by: 'user:user-1',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
}

const accessKeyCred: CredentialSummary = {
  id: 'cred-ak-1',
  material_owner_id: 'user-1',
  name: 'JumpServer API Key',
  kind: 'access_key',
  description: 'HMAC signing key',
  enabled: true,
  referenced_count: 0,
  created_by: 'user:user-1',
  created_at: '2026-12-29T00:00:00Z',
  updated_at: '2026-12-29T00:00:00Z',
}

function makeSource(overrides: Partial<ResourceSyncSource> = {}): ResourceSyncSource {
  return {
    id: 'src-1',
    workspace_id: 'w-personal',
    name: 'JumpServer Prod',
    provider_kind: 'jumpserver',
    api_base_url: 'https://jms.corp.internal',
    allow_insecure_http: false,
    gateway_host: 'koko.corp.internal',
    gateway_port: 2222,
    gateway_host_key_sha256: fingerprint,
    ssh_credential_id: sshCred.id,
    totp_credential_id: totpCred.id,
    access_key_credential_id: null,
    organization_id: null,
    organization_name: null,
    root_group_name: 'JumpServer',
    default_enabled: false,
    schedule_enabled: false,
    schedule_interval_minutes: null,
    synced_application_count: 15,
    unavailable_application_count: 1,
    last_synced_at: '2026-12-29T01:00:00Z',
    next_run_at: null,
    sync_in_progress: false,
    last_error_code: null,
    last_error_message: null,
    created_at: '2026-12-29T00:00:00Z',
    updated_at: '2026-12-29T01:00:00Z',
    ...overrides,
  }
}

beforeEach(() => {
  clearWorkspaces()
  rememberWorkspace(personalSpace)
  rememberWorkspace(teamSpace)
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() })
  establishLocalSession('fixture-csrf', { id: 'user-1', subject: 'user-1' })
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})

afterEach(() => {
  clearWorkspaces()
  clearSession()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('access_key credentials', () => {
  it('creates an access_key credential in personal scope, restricts it from shared spaces in local mode, and renders it in CredentialsCard', async () => {
    let postedBody: Record<string, unknown> | null = null
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && init?.method === 'POST') {
        postedBody = JSON.parse(String(init.body))
        return json(accessKeyCred, 201)
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/credentials' &&
        (!init?.method || init.method === 'GET')
      ) {
        return json([accessKeyCred])
      }
      if (url === '/api/v1/workspaces/ws-user-1/members') {
        return json([])
      }
      throw new Error(`unexpected fetch: ${init?.method ?? 'GET'} ${url}`)
    })

    // Shared space in local mode must not offer `access_key`
    const sharedModal = mount(CredentialEditorModal, {
      props: { modelValue: true, slug: 'team-ops' },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()
    expect(sharedModal.find('input[type="radio"][value="access_key"]').exists()).toBe(false)
    sharedModal.unmount()

    // Personal scope offers `access_key`
    const modal = mount(CredentialEditorModal, {
      props: { modelValue: true, slug: 'ws-user-1' },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    const radio = modal.find('input[type="radio"][value="access_key"]')
    expect(radio.exists()).toBe(true)
    await radio.setValue()

    await modal
      .find('input[placeholder="For example, production login"]')
      .setValue('JumpServer API Key')
    await modal.find('[data-access-key-id]').setValue('AKIA_JUMPSERVER_01')
    await modal.find('[data-secret-access-key]').setValue('secret://vault-prod/kv/jms#secret')
    await modal.find('form').trigger('submit')
    await flushPromises()

    expect(postedBody).toEqual({
      name: 'JumpServer API Key',
      kind: 'access_key',
      data: {
        type: 'access_key',
        access_key_id: 'AKIA_JUMPSERVER_01',
        secret_access_key: 'secret://vault-prod/kv/jms#secret',
      },
    })

    const card = mount(CredentialsCard, {
      props: { slug: 'ws-user-1' },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()
    expect(card.text()).toContain('JumpServer API Key')
    expect(card.text()).toContain('Access key')
    expect(card.find('[data-kind="access_key"]').exists()).toBe(true)
  })
})

describe('ResourceSyncSourcesModal creation, HTTP risk confirmation, and schedule governance', () => {
  it('creates a private-IP HTTP JumpServer source through 409 risk confirmation with a 60-minute access_key schedule and resumes paused schedules', async () => {
    const createPayloads: Array<Record<string, unknown>> = []
    const patchPayloads: Array<Record<string, unknown>> = []
    const pausedSource = makeSource({
      id: 'src-paused',
      name: 'JumpServer DR',
      access_key_credential_id: accessKeyCred.id,
      schedule_enabled: false,
      schedule_interval_minutes: 30,
      last_error_code: 'config_changed',
      last_error_message: 'Gateway port updated; confirm schedule to resume.',
    })

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'GET') {
        return json([pausedSource])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'GET') {
        return json([sshCred, totpCred, accessKeyCred])
      }
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'POST') {
        const parsed = JSON.parse(String(init?.body || '{}'))
        createPayloads.push(parsed)
        if (!parsed.confirm_insecure_http_risk) {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'Plain HTTP confirmation required',
                details: { reason: 'insecure_http_risk_confirmation_required' },
              },
            },
            409,
          )
        }
        return json(
          makeSource({
            id: 'src-http-1',
            name: String(parsed.name),
            api_base_url: String(parsed.api_base_url),
            allow_insecure_http: true,
            gateway_host: String(parsed.gateway_host),
            gateway_port: Number(parsed.gateway_port),
            ssh_credential_id: String(parsed.ssh_credential_id),
            totp_credential_id: String(parsed.totp_credential_id),
            access_key_credential_id: String(parsed.access_key_credential_id),
            schedule_enabled: true,
            schedule_interval_minutes: Number(parsed.schedule_interval_minutes),
            next_run_at: '2026-12-29T02:00:00Z',
          }),
          201,
        )
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/resource-sync-sources/src-paused' &&
        method === 'PATCH'
      ) {
        const parsed = JSON.parse(String(init?.body || '{}'))
        patchPayloads.push(parsed)
        return json({
          ...pausedSource,
          schedule_enabled: true,
          last_error_code: null,
          last_error_message: null,
        })
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })

    const modal = mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    // Paused source displays localized error reason and Resume schedule action
    expect(modal.text()).toContain('Paused: Gateway configuration changed')
    await modal.get('[data-resume-schedule]').trigger('click')
    await flushPromises()
    expect(patchPayloads).toEqual([{ schedule_enabled: true, schedule_interval_minutes: 30 }])

    // Open New sync source wizard
    await modal.get('[data-new-sync-source]').trigger('click')
    await flushPromises()

    await modal.get('[data-sync-name]').setValue('JumpServer Inner')
    expect(modal.find('[data-allow-insecure-http]').exists()).toBe(false)
    // Advanced & schedule disclosure is collapsed by default on create
    expect(modal.get('[data-sync-advanced]').attributes('open')).toBeUndefined()

    await modal.get('[data-sync-api-url]').setValue('http://10.10.20.15:8080')
    expect(modal.find('[data-allow-insecure-http]').exists()).toBe(true)
    await modal.get('[data-allow-insecure-http]').setValue(true)

    // Switching back to https:// hides and resets the plain-HTTP checkbox
    await modal.get('[data-sync-api-url]').setValue('https://10.10.20.15:8443')
    expect(modal.find('[data-allow-insecure-http]').exists()).toBe(false)
    await modal.get('[data-sync-api-url]').setValue('http://10.10.20.15:8080')
    expect(modal.find('[data-allow-insecure-http]').exists()).toBe(true)
    await modal.get('[data-allow-insecure-http]').setValue(true)

    // KoKo SSH gateway host auto-derives from Web API URL until manually edited
    expect((modal.get('[data-sync-gateway-host]').element as HTMLInputElement).value).toBe(
      '10.10.20.15',
    )
    await modal.get('[data-sync-gateway-port]').setValue('2222')
    await modal.get('[data-sync-root-group]').setValue('Inner Bastion')

    // Schedule switch starts disabled until an access_key credential is selected
    const scheduleSwitch = () => modal.get('[data-sync-schedule-enabled] button[role="switch"]')
    expect(scheduleSwitch().attributes('disabled')).toBeDefined()

    // Create mode always defaults SSH to direct entry instead of pre-selecting unrelated credentials
    expect(modal.find('[data-inline-ssh-card]').exists()).toBe(true)

    await modal.get('[data-toggle-existing-ssh]').trigger('click')
    await modal.get('[data-toggle-existing-access-key]').trigger('click')
    await modal.get('[data-toggle-existing-totp]').trigger('click')
    await flushPromises()

    const selects = modal.findAllComponents(BaseSelect)
    const sshSelect = selects.find((s) => s.props('ariaLabel') === 'SSH login credential')!
    const totpSelect = selects.find((s) => s.props('ariaLabel') === 'TOTP credential (optional)')!
    const akSelect = selects.find(
      (s) => s.props('ariaLabel') === 'Access key credential (optional)',
    )!
    sshSelect.vm.$emit('update:modelValue', sshCred.id)
    totpSelect.vm.$emit('update:modelValue', totpCred.id)
    akSelect.vm.$emit('update:modelValue', accessKeyCred.id)
    await flushPromises()

    expect(scheduleSwitch().attributes('disabled')).toBeUndefined()
    await scheduleSwitch().trigger('click')
    await flushPromises()

    const intervalInput = modal.get('[data-sync-schedule-interval]')
    expect((intervalInput.element as HTMLInputElement).value).toBe('60')

    // Save only triggers 409 insecure_http_risk_confirmation_required without firing /sync
    await modal.get('[data-save-only-sync-source]').trigger('click')
    await flushPromises()

    expect(createPayloads).toHaveLength(1)
    expect(createPayloads[0]).toEqual({
      name: 'JumpServer Inner',
      provider_kind: 'jumpserver',
      api_base_url: 'http://10.10.20.15:8080',
      allow_insecure_http: true,
      gateway_host: '10.10.20.15',
      gateway_port: 2222,
      ssh_credential_id: sshCred.id,
      totp_credential_id: totpCred.id,
      access_key_credential_id: accessKeyCred.id,
      root_group_name: 'Inner Bastion',
      default_enabled: false,
      schedule_enabled: true,
      schedule_interval_minutes: 60,
    })

    // Confirm HTTP plaintext risk modal -> retries with confirm_insecure_http_risk: true
    const confirmBtn = modal.get('[data-confirm-insecure-http]')
    await confirmBtn.trigger('click')
    await flushPromises()

    expect(createPayloads).toHaveLength(2)
    expect(createPayloads[1]).toMatchObject({
      allow_insecure_http: true,
      confirm_insecure_http_risk: true,
      access_key_credential_id: accessKeyCred.id,
      schedule_enabled: true,
      schedule_interval_minutes: 60,
    })

    // Returned to list view with newly created source rendered
    expect(modal.text()).toContain('JumpServer Inner')
    expect(modal.text()).toContain('Every 60 min')
    expect(modal.text()).toContain('10.10.20.15:2222')
  })

  it('creates reusable SSH & Access Key credentials inline and runs initial sync immediately via Create & sync now', async () => {
    const credentialCreates: Array<Record<string, unknown>> = []
    const syncCalls: Array<Record<string, unknown>> = []

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'GET') {
        return json([])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'GET') {
        return json([])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'))
        credentialCreates.push(body)
        if (body.kind === 'password') {
          return json(
            { ...sshCred, id: 'cred-inline-ssh', name: String(body.name), kind: 'password' },
            201,
          )
        }
        return json({ ...accessKeyCred, id: 'cred-inline-ak', name: String(body.name) }, 201)
      }
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'POST') {
        const parsed = JSON.parse(String(init?.body || '{}'))
        return json(
          makeSource({
            id: 'src-inline-1',
            name: String(parsed.name),
            api_base_url: String(parsed.api_base_url),
            gateway_host: String(parsed.gateway_host),
            gateway_port: Number(parsed.gateway_port),
            ssh_credential_id: String(parsed.ssh_credential_id),
            access_key_credential_id: parsed.access_key_credential_id
              ? String(parsed.access_key_credential_id)
              : null,
          }),
          201,
        )
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/resource-sync-sources/src-inline-1/sync' &&
        method === 'POST'
      ) {
        const body = JSON.parse(String(init?.body || '{}'))
        syncCalls.push(body)
        return json({
          source: makeSource({
            id: 'src-inline-1',
            name: 'JMS Cloud',
            ssh_credential_id: 'cred-inline-ssh',
            access_key_credential_id: 'cred-inline-ak',
            synced_application_count: 8,
          }),
          created_count: 8,
          updated_count: 0,
          unchanged_count: 0,
          deactivated_count: 0,
          restored_count: 0,
          groups_created_count: 2,
        })
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })

    const modal = mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    await modal.get('[data-new-sync-source]').trigger('click')
    await flushPromises()

    // With 0 existing SSH credentials, SSH login defaults directly to inline creation mode
    expect(modal.find('[data-inline-ssh-card]').exists()).toBe(true)

    await modal.get('[data-sync-name]').setValue('JMS Cloud')
    await modal.get('[data-sync-api-url]').setValue('https://jms.cloud.example:8443')
    expect((modal.get('[data-sync-gateway-host]').element as HTMLInputElement).value).toBe(
      'jms.cloud.example',
    )

    // Manual edit stops further URL changes from overwriting gateway host
    await modal.get('[data-sync-gateway-host]').setValue('koko.cloud.example')
    await modal.get('[data-sync-api-url]').setValue('https://jms-v2.cloud.example')
    expect((modal.get('[data-sync-gateway-host]').element as HTMLInputElement).value).toBe(
      'koko.cloud.example',
    )

    await modal.get('[data-inline-ssh-password]').setValue('ssh-s3cr3t!')

    // Toggle Access Key to inline creation mode as well
    await modal.get('[data-toggle-inline-access-key]').trigger('click')
    await modal.get('[data-inline-ak-id]').setValue('AK_INLINE_01')
    await modal.get('[data-inline-ak-secret]').setValue('SK_INLINE_SECRET_01')

    // Default form submit (Enter key / primary CTA) runs Create & sync now
    await modal.get('[data-sync-source-form]').trigger('submit')
    await flushPromises()

    expect(credentialCreates).toEqual([
      {
        name: 'JMS Cloud · SSH',
        kind: 'password',
        data: { type: 'password', password: 'ssh-s3cr3t!' },
      },
      {
        name: 'JMS Cloud · Access Key',
        kind: 'access_key',
        data: {
          type: 'access_key',
          access_key_id: 'AK_INLINE_01',
          secret_access_key: 'SK_INLINE_SECRET_01',
        },
      },
    ])
    expect(syncCalls).toEqual([{ auth: { mode: 'access_key', credential_id: 'cred-inline-ak' } }])
    expect(modal.find('[data-sync-run-result]').exists()).toBe(true)
    expect(modal.get('[data-sync-created-count]').text()).toBe('8')
    expect(modal.emitted('synced')).toHaveLength(1)
  })

  it('transitions directly into single-run authentication dialog when Create & sync now is used without an Access Key', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'GET') {
        return json([])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'GET') {
        return json([sshCred])
      }
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'POST') {
        const parsed = JSON.parse(String(init?.body || '{}'))
        return json(
          makeSource({
            id: 'src-manual-1',
            name: String(parsed.name),
            access_key_credential_id: null,
          }),
          201,
        )
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })

    const modal = mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    await modal.get('[data-new-sync-source]').trigger('click')
    await modal.get('[data-sync-name]').setValue('JMS Manual')
    await modal.get('[data-sync-api-url]').setValue('https://jms.manual.internal')
    await modal.get('[data-toggle-existing-ssh]').trigger('click')
    await flushPromises()
    const sshSelect = modal
      .findAllComponents(BaseSelect)
      .find((s) => s.props('ariaLabel') === 'SSH login credential')!
    sshSelect.vm.$emit('update:modelValue', sshCred.id)
    await flushPromises()
    // Default form submit (Enter key / primary CTA) runs Create & sync now
    await modal.get('[data-sync-source-form]').trigger('submit')
    await flushPromises()

    // Immediately opens the single-run authentication dialog ready for Web password / Bearer token
    expect(modal.find('[data-run-sync-form]').exists()).toBe(true)
    expect(modal.find('[data-sync-web-username]').exists()).toBe(true)
  })
})

describe('Manual sync interactive MFA and organization picker workflow', () => {
  it('handles web_password -> 409 upstream_mfa_required -> OTP/bound-TOTP + 409 organization_selection_required -> sync summary', async () => {
    const syncPayloads: Array<Record<string, unknown>> = []
    const source = makeSource({ access_key_credential_id: null, totp_credential_id: totpCred.id })

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'GET') {
        return json([source])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'GET') {
        return json([sshCred, totpCred])
      }
      if (
        url === '/api/v1/workspaces/ws-user-1/resource-sync-sources/src-1/sync' &&
        method === 'POST'
      ) {
        const body = JSON.parse(String(init?.body || '{}'))
        syncPayloads.push(body)
        const auth = body.auth as Record<string, unknown>

        // Step 1: No OTP / bound TOTP -> 409 upstream_mfa_required
        if (!auth.otp_code && !auth.use_bound_totp) {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'MFA required',
                details: { reason: 'upstream_mfa_required' },
              },
            },
            409,
          )
        }

        // Step 2: MFA provided, no organization selected -> 409 organization_selection_required
        if (!body.organization_id) {
          return json(
            {
              error: {
                code: 'CONFLICT',
                message: 'Multiple organizations available',
                details: {
                  reason: 'organization_selection_required',
                  organizations: [
                    { id: 'org-default', name: 'Default' },
                    { id: 'org-prod', name: 'Production Core' },
                  ],
                },
              },
            },
            409,
          )
        }

        // Step 3: MFA + selected organization -> sync succeeds
        return json({
          source: {
            ...source,
            organization_id: String(body.organization_id),
            organization_name: String(body.organization_name),
            synced_application_count: 27,
          },
          created_count: 12,
          updated_count: 3,
          unchanged_count: 12,
          deactivated_count: 2,
          restored_count: 1,
          groups_created_count: 4,
        })
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })

    const modal = mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    await modal.get('[data-sync-now]').trigger('click')
    await flushPromises()

    await modal.get('[data-sync-web-username]').setValue('alice')
    await modal.get('[data-sync-web-password]').setValue('s3cr3t-pass')
    expect(modal.find('[data-sync-mfa-section]').exists()).toBe(false)

    // Attempt 1: triggers 409 upstream_mfa_required
    await modal.get('[data-run-sync-form]').trigger('submit')
    await flushPromises()

    expect(modal.find('[data-sync-mfa-section]').exists()).toBe(true)
    expect(modal.find('[data-sync-otp-code]').exists()).toBe(true)
    expect(modal.find('[data-sync-use-bound-totp]').exists()).toBe(true)

    // Attempt 2: enter manual OTP code -> triggers 409 organization_selection_required
    await modal.get('[data-sync-otp-code]').setValue('654321')
    await modal.get('[data-run-sync-form]').trigger('submit')
    await flushPromises()

    expect(syncPayloads[1]).toEqual({
      auth: {
        mode: 'web_password',
        username: 'alice',
        password: 's3cr3t-pass',
        otp_code: '654321',
      },
    })
    expect(modal.find('[data-sync-org-picker]').exists()).toBe(true)

    // Attempt 3: switch to bound TOTP credential + pick "Production Core" organization
    await modal.get('[data-sync-use-bound-totp]').setValue(true)
    await modal.get('[data-sync-org-option="org-prod"] input[type="radio"]').setValue()
    await modal.get('[data-run-sync-form]').trigger('submit')
    await flushPromises()

    expect(syncPayloads[2]).toEqual({
      auth: {
        mode: 'web_password',
        username: 'alice',
        password: 's3cr3t-pass',
        use_bound_totp: true,
      },
      organization_id: 'org-prod',
      organization_name: 'Production Core',
    })

    // Result summary rendered and `synced` emitted
    expect(modal.find('[data-sync-run-result]').exists()).toBe(true)
    expect(modal.get('[data-sync-created-count]').text()).toBe('12')
    expect(modal.get('[data-sync-updated-count]').text()).toBe('3')
    expect(modal.get('[data-sync-deactivated-count]').text()).toBe('2')
    expect(modal.get('[data-sync-restored-count]').text()).toBe('1')
    expect(modal.get('[data-sync-groups-created-count]').text()).toBe('4')
    expect(modal.emitted('synced')).toHaveLength(1)
  })
})

describe('Sync source deletion modes and ApplicationsPage synced badges', () => {
  it('supports explicit detach vs delete_applications deletion modes', async () => {
    const deletedUrls: string[] = []
    const srcA = makeSource({ id: 'src-a', name: 'Source Keep' })
    const srcB = makeSource({ id: 'src-b', name: 'Source Purge' })

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces/ws-user-1/resource-sync-sources' && method === 'GET') {
        return json([srcA, srcB])
      }
      if (url === '/api/v1/workspaces/ws-user-1/credentials' && method === 'GET') {
        return json([sshCred])
      }
      if (
        url.startsWith('/api/v1/workspaces/ws-user-1/resource-sync-sources/') &&
        method === 'DELETE'
      ) {
        deletedUrls.push(url)
        return json(null, 204)
      }
      throw new Error(`unexpected fetch: ${method} ${url}`)
    })

    const modal = mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
    await flushPromises()

    // 1. Default safe mode: detach
    await modal.get('[data-sync-source-row="src-a"] [data-delete-sync-source]').trigger('click')
    await flushPromises()
    await modal.get('[data-confirm-delete-sync-source]').trigger('click')
    await flushPromises()
    expect(deletedUrls[0]).toBe(
      '/api/v1/workspaces/ws-user-1/resource-sync-sources/src-a?mode=detach',
    )

    // 2. Explicit cascade mode: delete_applications
    await modal.get('[data-sync-source-row="src-b"] [data-delete-sync-source]').trigger('click')
    await flushPromises()
    await modal.get('[data-delete-mode="delete_applications"] input[type="radio"]').setValue()
    await modal.get('[data-confirm-delete-sync-source]').trigger('click')
    await flushPromises()
    expect(deletedUrls[1]).toBe(
      '/api/v1/workspaces/ws-user-1/resource-sync-sources/src-b?mode=delete_applications',
    )
    expect(modal.emitted('synced')).toHaveLength(2)
  })

  it('renders Synced and Upstream unavailable badges on ApplicationsPage and disables enabling revoked targets', async () => {
    const policyCalls: Array<{ id: string; body: Record<string, unknown> }> = []
    const sshType: ApplicationTypeView = {
      type_id: 'ssh-tunnel',
      display_name: 'SSH',
      declaration: {
        id: 'ssh-tunnel',
        display_name: 'SSH',
        config_schema_version: 1,
        config_schema: { type: 'object', additionalProperties: false, properties: {} },
        credential_slots: [],
        network_slots: [],
        operations: [],
        ui: { field_order: [] },
      },
    }
    const apps: ApplicationSummary[] = [
      {
        id: 'app-synced-ok',
        name: 'orders-node-01',
        type_id: 'ssh-tunnel',
        operations: ['ssh.connect'],
        policy: { enabled: false, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: 'connected',
        sync_source_id: 'src-1',
        sync_source_name: 'JumpServer Prod',
        sync_provider_kind: 'jumpserver',
        upstream_unavailable: false,
      },
      {
        id: 'app-synced-revoked',
        name: 'legacy-billing-02',
        type_id: 'ssh-tunnel',
        operations: ['ssh.connect'],
        policy: { enabled: false, max_duration_seconds: 30 },
        config_version: 1,
        connection_state: 'connected',
        sync_source_id: 'src-1',
        sync_source_name: 'JumpServer Prod',
        sync_provider_kind: 'jumpserver',
        upstream_unavailable: true,
      },
    ]
    const makeDetail = (id: string, name: string, unavailable: boolean): ApplicationDetail => ({
      id,
      name,
      type_id: 'ssh-tunnel',
      config_schema_version: 1,
      config: { host: 'koko.corp.internal', port: 2222, user: `alice#root#${id}` },
      credential_bindings: {},
      network_bindings: {},
      operations: ['ssh.connect'],
      policy: { enabled: false, max_duration_seconds: 30 },
      config_version: 1,
      connection_state: {
        state: 'connected',
        checked_config_version: 1,
        checked_at: '2026-12-29T00:00:00Z',
      },
      sync_source_id: 'src-1',
      sync_source_name: 'JumpServer Prod',
      sync_provider_kind: 'jumpserver',
      upstream_unavailable: unavailable,
      created_at: '2026-12-29T00:00:00Z',
      updated_at: '2026-12-29T00:00:00Z',
    })

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url === '/api/v1/workspaces' && method === 'GET') return json([personalSpace])
      if (url === '/api/v1/application-types' && method === 'GET') return json([sshType])
      if (url === '/api/v1/workspaces/ws-user-1/application-groups' && method === 'GET')
        return json([])
      if (url === '/api/v1/workspaces/ws-user-1/applications' && method === 'GET') return json(apps)
      if (url === '/api/v1/workspaces/ws-user-1/applications/app-synced-ok' && method === 'GET')
        return json(makeDetail('app-synced-ok', 'orders-node-01', false))
      if (
        url === '/api/v1/workspaces/ws-user-1/applications/app-synced-revoked' &&
        method === 'GET'
      )
        return json(makeDetail('app-synced-revoked', 'legacy-billing-02', true))
      if (
        url === '/api/v1/workspaces/ws-user-1/applications/app-synced-ok/policy' &&
        method === 'PUT'
      ) {
        const body = JSON.parse(String(init?.body || '{}'))
        policyCalls.push({ id: 'app-synced-ok', body })
        apps[0]!.policy.enabled = Boolean(body.enabled)
        return json(null, 204)
      }
      throw new Error(`unexpected fetch on ApplicationsPage mount: ${method} ${url}`)
    })

    await refreshWorkspaces()
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:pathMatch(.*)*', component: ApplicationsPage }],
    })
    await router.push('/applications')
    const page = mount(ApplicationsPage, { global: { plugins: [router] } })
    await flushPromises()

    // Resource sync toolbar button renders active source count badge without eager fetch
    const syncBtn = page.get('[data-open-resource-sync]')
    expect(syncBtn.text()).toContain('Resource sync')
    expect(page.get('[data-resource-sync-count]').text()).toBe('1')

    // Both rows show Synced · JumpServer Prod badge
    const syncBadges = page.findAll('[data-sync-badge]')
    expect(syncBadges).toHaveLength(2)
    expect(syncBadges[0]!.text()).toBe('Synced · JumpServer Prod')

    // Only revoked row shows Upstream unavailable and disables its inline enable switch
    const okRow = page.get('#catalog-application-app-synced-ok')
    const revokedRow = page.get('#catalog-application-app-synced-revoked')
    expect(okRow.find('[data-upstream-unavailable]').exists()).toBe(false)
    expect(revokedRow.get('[data-upstream-unavailable]').text()).toContain('Upstream unavailable')

    const revokedSwitch = revokedRow.get('[data-application-enable-switch]')
    expect(revokedSwitch.attributes('disabled')).toBeDefined()
    expect(revokedSwitch.attributes('title')).toContain('Upstream access was revoked or removed')

    const okSwitch = okRow.get('[data-application-enable-switch]')
    expect(okSwitch.attributes('disabled')).toBeUndefined()
    await okSwitch.trigger('click')
    await flushPromises()
    expect(policyCalls).toEqual([
      { id: 'app-synced-ok', body: { enabled: true, max_duration_seconds: 30 } },
    ])
  })
})

describe('Folder mappings', () => {
  const folders = [
    { id: 'n-prod', name: 'Prod', parent_id: null, path: 'Prod' },
    { id: 'n-a', name: 'API', parent_id: 'n-prod', path: 'Prod/API' },
    { id: 'n-b', name: 'Web', parent_id: null, path: 'Web' },
    { id: 'n-test', name: 'Test', parent_id: null, path: 'Test' },
    { id: 'n-test-api', name: 'API', parent_id: 'n-test', path: 'Test/API' },
  ]
  const organization = { id: 'org-1', name: 'Production' }
  const initial = { source_node_id: 'n-a', destination_group_id: 'g-1' }
  const groups = [
    { id: 'g-ops', name: 'Ops', parent_id: null, path: 'Ops', depth: 1 },
    { id: 'g-1', name: 'Hosts', parent_id: 'g-ops', path: 'Ops/Hosts', depth: 2 },
    { id: 'g-dev', name: 'Dev', parent_id: null, path: 'Dev', depth: 1 },
    { id: 'g-2', name: 'Hosts', parent_id: 'g-dev', path: 'Dev/Hosts', depth: 2 },
    { id: 'g-max', name: 'Limit', parent_id: 'g-2', path: 'Dev/Hosts/Limit', depth: 8 },
  ]
  const preview = {
    organization,
    matched_count: 7,
    guarded_count: 3,
    created_count: 3,
    moved_count: 1,
    groups_created_count: 2,
    manual_override_count: 1,
    out_of_scope_count: 2,
    deactivated_count: 0,
  }

  function setup(
    source: ResourceSyncSource,
    handler: (action: string, body: Record<string, unknown>) => Response,
  ) {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const action = String(input).split('/').at(-1)!
      if (action === 'credentials') return json([sshCred, accessKeyCred])
      if (action === 'application-groups') return json(groups)
      if (action === 'resource-sync-sources' && init?.method === 'GET') return json([source])
      return handler(action, JSON.parse(String(init?.body || '{}')))
    })
    return mount(ResourceSyncSourcesModal, {
      props: { modelValue: true, workspace: personalSpace },
      global: { stubs: { teleport: true } },
    })
  }

  it('navigates both folder trees, filters with ancestors and submits IDs for duplicate leaf names', async () => {
    const source = makeSource({ access_key_credential_id: accessKeyCred.id })
    const calls: Array<[string, Record<string, unknown>]> = []
    const modal = setup(source, (action, body) => {
      calls.push([action, body])
      if (action === 'folders') return json({ organization, folders })
      if (action === 'preview') return json(preview)
      if (action === 'sync') return json({ ...preview, source })
      throw new Error(action)
    })
    await flushPromises()
    await modal.get('[data-map-folders]').trigger('click')
    async function submit() {
      await modal.get('[data-run-sync-form]').trigger('submit')
      await flushPromises()
    }
    await submit()
    const item = (path: string) => `[role="treeitem"][aria-label="${path}"]`
    const upstream = modal.get('[data-mapping-source]')
    await upstream.get('button').trigger('click')
    const tree = upstream.get('[role="tree"]')
    expect(tree.get(item('Prod')).attributes('aria-expanded')).toBe('true')
    expect(tree.get(item('Prod/API')).text()).toBe('API')
    expect(tree.get(item('Test/API')).text()).toBe('API')
    await tree.get(item('Prod')).get('[data-tree-toggle]').trigger('click')
    expect(tree.get(item('Prod')).attributes('aria-expanded')).toBe('false')
    expect(tree.find(item('Prod/API')).exists()).toBe(false)
    expect(tree.find(item('Test/API')).exists()).toBe(true)
    const search = upstream.get('input[type="search"]')
    await search.setValue('api')
    expect(tree.find(item('Web')).exists()).toBe(false)
    expect(tree.find(item('Prod')).exists()).toBe(true)
    expect(tree.find(item('Prod/API')).exists()).toBe(true)
    await search.setValue('')
    expect(tree.find(item('Prod/API')).exists()).toBe(false)
    await search.setValue('test/api')
    expect(tree.find(item('Prod')).exists()).toBe(false)
    await tree.get(item('Test/API')).trigger('click')
    expect(modal.find('[data-mapping-source] [role="tree"]').exists()).toBe(false)

    const destination = modal.get('[data-mapping-destination]')
    await destination.get('button').trigger('click')
    const localTree = destination.get('[role="tree"]')
    expect(localTree.get(item('Top level')).attributes('aria-selected')).toBe('true')
    const disabled = localTree.get(item('Dev/Hosts/Limit'))
    expect(disabled.attributes('aria-disabled')).toBe('true')
    await disabled.trigger('click')
    expect(modal.get('[data-mapping-destination] button').text()).toBe('Top level')
    await localTree.get(item('Dev')).trigger('keydown', { key: 'ArrowLeft' })
    expect(localTree.get(item('Dev')).attributes('aria-expanded')).toBe('false')
    expect(localTree.find(item('Dev/Hosts')).exists()).toBe(false)
    expect(localTree.get(item('Ops/Hosts')).text()).toBe('Hosts')
    await localTree.get(item('Dev')).trigger('keydown', { key: 'ArrowRight' })
    expect(localTree.get(item('Dev')).attributes('aria-expanded')).toBe('true')
    await localTree.get(item('Dev/Hosts')).trigger('click')
    expect(modal.get('[data-folder-mappings]').text()).toContain('Dev/Hosts/API')
    await submit()
    await submit()
    expect(calls.map(([action]) => action)).toEqual(['folders', 'preview', 'sync'])
    for (const [, body] of calls.slice(1)) {
      expect(body.folder_mappings).toEqual([
        { source_node_id: 'n-test-api', destination_group_id: 'g-2' },
      ])
    }
  })

  it('loads existing mappings and requires a fresh preview after edits, then saves only stable IDs', async () => {
    const source = makeSource({ folder_mappings: [initial] })
    const calls: Array<[string, Record<string, unknown>]> = []
    const modal = setup(source, (action, body) => {
      calls.push([action, body])
      if (action === 'folders') return json({ organization, folders, continuation_token: 'first' })
      if (action === 'preview')
        return json({ ...preview, continuation_token: 'next-' + calls.length })
      if (action === 'sync') return json({ ...preview, source })
      throw new Error(action)
    })
    await flushPromises()
    await modal.get('[data-map-folders]').trigger('click')
    await modal.get('[data-sync-web-username]').setValue('alice')
    await modal.get('[data-sync-web-password]').setValue('once')
    async function submit() {
      await modal.get('[data-run-sync-form]').trigger('submit')
      await flushPromises()
    }
    await submit()
    expect(modal.get('[data-folder-mappings]').text()).toContain('Ops/Hosts/API')
    expect(modal.find('[data-sync-web-password]').exists()).toBe(false)
    await submit()
    expect(modal.get('[data-sync-preview]').text()).toContain('Outside selection')
    expect(modal.get('[data-sync-preview]').text()).toContain('New hosts with SSH guards')
    expect(calls[1]).toEqual([
      'preview',
      {
        auth: { mode: 'continuation', token: 'first' },
        organization_id: organization.id,
        folder_mappings: [initial],
      },
    ])
    await modal.get('[data-add-mapping]').trigger('click')
    expect(modal.find('[data-sync-preview]').exists()).toBe(false)
    await submit()
    expect(calls).toHaveLength(2)
    const second = modal.findAll('[data-mapping-source]')[1]
    await second.get('button').trigger('click')
    await second.get('[role="treeitem"][aria-label="Web"]').trigger('click')
    await submit()
    expect(calls[2][0]).toBe('preview')
    await submit()
    expect(calls[3]).toEqual([
      'sync',
      {
        auth: { mode: 'continuation', token: 'next-3' },
        organization_id: organization.id,
        folder_mappings: [initial, { source_node_id: 'n-b', destination_group_id: null }],
      },
    ])
    expect(modal.emitted('synced')).toHaveLength(1)
  })

  it('reauthenticates after a spent token, keeps the draft and requires a new preview to clear mappings', async () => {
    const source = makeSource({ folder_mappings: [initial] })
    const calls: Array<[string, Record<string, unknown>]> = []
    const modal = setup(source, (action, body) => {
      calls.push([action, body])
      if (action === 'folders')
        return json({ organization, folders, continuation_token: 'ticket-' + calls.length })
      if (action === 'preview' && calls.length === 2)
        return json({ error: { code: 'CONFLICT', message: 'The login expired.' } }, 409)
      if (action === 'preview') return json({ ...preview, continuation_token: 'apply' })
      if (action === 'sync') return json({ ...preview, source: { ...source, folder_mappings: [] } })
      throw new Error(action)
    })
    await flushPromises()
    await modal.get('[data-map-folders]').trigger('click')
    async function submit() {
      await modal.get('[data-run-sync-form]').trigger('submit')
      await flushPromises()
    }
    await modal.get('[data-sync-web-username]').setValue('alice')
    await modal.get('[data-sync-web-password]').setValue('once')
    await submit()
    await modal.get('[data-remove-mapping]').trigger('click')
    expect(modal.text()).toContain('All authorized hosts')
    await submit()
    expect(modal.text()).toContain('Sign in again')
    expect(modal.get('[data-sync-web-password]').element).toHaveProperty('value', '')
    await modal.get('[data-sync-web-password]').setValue('retry')
    await submit()
    expect(modal.find('[data-mapping-source]').exists()).toBe(false)
    await submit()
    expect(calls[3][1]).toMatchObject({
      auth: { mode: 'continuation', token: 'ticket-3' },
      folder_mappings: [],
    })
    expect(modal.get('[data-run-sync-submit]').text()).toBe('Sync all authorized hosts')
    await submit()
    expect(calls[4]).toEqual([
      'sync',
      {
        auth: { mode: 'continuation', token: 'apply' },
        organization_id: organization.id,
        folder_mappings: [],
      },
    ])
  })

  it('keeps schedules off until selection and never starts a full sync when creating a mapped source', async () => {
    const source = makeSource({ access_key_credential_id: accessKeyCred.id })
    const actions: string[] = []
    let payload: Record<string, unknown> | undefined
    const modal = setup(source, (action, body) => {
      actions.push(action)
      if (action === 'resource-sync-sources') {
        payload = body
        return json({ ...source, id: 'src-2' }, 201)
      }
      if (action === 'folders') return json({ organization, folders })
      if (action === 'preview')
        return json({ error: { code: 'CONFLICT', message: 'Folder name conflict' } }, 409)
      throw new Error(action)
    })
    await flushPromises()
    await modal.get('[data-new-sync-source]').trigger('click')
    await modal.get('[data-sync-name]').setValue('Mapped')
    await modal.get('[data-sync-api-url]').setValue('https://jms.example.test')
    await modal.get('[data-toggle-existing-ssh]').trigger('click')
    await modal.get('[data-toggle-existing-access-key]').trigger('click')
    const selects = modal.findAllComponents(BaseSelect)
    for (const select of selects) {
      const id = select
        .props('options')
        .find((opt) => opt.value === sshCred.id || opt.value === accessKeyCred.id)
      if (id) select.vm.$emit('update:modelValue', id.value)
    }
    await flushPromises()
    await modal.get('[data-sync-schedule-enabled] button').trigger('click')
    await modal.get('[data-map-before-sync] button').trigger('click')
    await modal.get('[data-sync-source-form]').trigger('submit')
    await flushPromises()
    expect(payload?.schedule_enabled).toBe(false)
    expect(actions).toEqual(['resource-sync-sources', 'folders'])
    const select = modal.get('[data-mapping-source]')
    await select.get('button').trigger('click')
    await select.get('[role="treeitem"][aria-label="Prod/API"]').trigger('click')
    await modal.get('[data-run-sync-form]').trigger('submit')
    await flushPromises()
    expect(modal.text()).toContain('Folder name conflict')
    expect(actions).toEqual(['resource-sync-sources', 'folders', 'preview'])
    expect(modal.find('[data-sync-preview]').exists()).toBe(false)
  })
})
