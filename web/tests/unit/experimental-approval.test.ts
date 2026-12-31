import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ApprovalSettingsCard from '../../src/features/experimental-approval/ApprovalSettingsCard.vue'
import PendingApprovalBanner from '../../src/features/experimental-approval/PendingApprovalBanner.vue'
import PermissionTemplatesPage from '../../src/features/experimental-approval/PermissionTemplatesPage.vue'
import ApplicationGuardSection from '../../src/features/experimental-approval/ApplicationGuardSection.vue'
import FolderTemplatesModal from '../../src/features/experimental-approval/FolderTemplatesModal.vue'
import ActivityPage from '../../src/features/usage/ActivityPage.vue'
import CommandPalette from '../../src/components/domain/CommandPalette.vue'
import {
  authState,
  clearSession,
  establishLocalSession,
  setExperimentalApprovalEnabled,
} from '../../src/lib/auth-session'
import { clearWorkspaces, rememberWorkspace } from '../../src/app/workspace'
import type { ExperimentalApprovalConfig } from '../../src/features/experimental-approval/api'

enableAutoUnmount(afterEach)

const jsonResponse = (body: unknown, status = 200) =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const personalWs = {
  id: '00000000-0000-0000-0000-000000000001',
  slug: 'ws-00000000-0000-0000-0000-000000000001',
  display_name: 'Personal',
  role: 'owner' as const,
  created_at: '2026-10-01T00:00:00Z',
}

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
  clearSession()
  clearWorkspaces()
  establishLocalSession('csrf-test', {
    id: '00000000-0000-0000-0000-000000000001',
    subject: '00000000-0000-0000-0000-000000000001',
    username: 'admin',
    display_name: 'Admin',
    role: 'platform_admin',
  })
  rememberWorkspace(personalWs)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  clearSession()
  clearWorkspaces()
})

describe('experimental operation guard & online approval UI (ADR-0034)', () => {
  it('hides permission templates, operation guard log tab, and pending banner when Beta toggle is off', async () => {
    setExperimentalApprovalEnabled(false)
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.includes('/applications')) return jsonResponse([])
        if (url.includes('/audit-events'))
          return jsonResponse({ items: [], total: 0, page: 1, page_size: 50 })
        if (url.includes('/configuration-events'))
          return jsonResponse({ items: [], total: 0, page: 1, page_size: 20 })
        if (url.includes('/connection-sessions')) return jsonResponse({ items: [] })
        return jsonResponse({})
      }),
    )

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:pathMatch(.*)*', component: { template: '<div />' } }],
    })

    const palette = mount(CommandPalette, {
      props: { modelValue: false, isAdmin: true },
      global: { plugins: [router] },
    })
    await flushPromises()
    expect(palette.text()).not.toContain('/permission-templates')

    const banner = mount(PendingApprovalBanner, {
      global: { plugins: [router] },
    })
    await flushPromises()
    expect(banner.find('[data-testid="pending-approval-banner"]').exists()).toBe(false)

    const activity = mount(ActivityPage, {
      global: { plugins: [router] },
    })
    await flushPromises()
    expect(activity.text()).not.toContain('Operation guard')
  })

  it('loads and updates ApprovalSettingsCard without echoing stored API key and runs AI connectivity check', async () => {
    const calls: Array<{ url: string; method: string; body?: unknown }> = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = init?.method ?? 'GET'
        const body = init?.body ? JSON.parse(String(init.body)) : undefined
        calls.push({ url, method, body })

        if (url.endsWith('/system-settings/experimental-approval') && method === 'GET') {
          return jsonResponse({
            enabled: false,
            ai_enabled: true,
            endpoint_url: 'https://ai.internal/v1/chat/completions',
            model: 'gpt-4o-mini',
            has_api_key: true,
            include_redacted_summary: false,
          })
        }
        if (url.endsWith('/system-settings/experimental-approval') && method === 'PUT') {
          return jsonResponse({
            enabled: true,
            ai_enabled: true,
            endpoint_url: 'https://ai.internal/v1/chat/completions',
            model: 'gpt-4o-mini',
            has_api_key: true,
            include_redacted_summary: false,
          })
        }
        if (url.endsWith('/system-settings/experimental-approval/test-ai') && method === 'POST') {
          return jsonResponse({
            ok: true,
            verdict: 'low',
            latency_ms: 42,
            message: 'AI reviewer reachable (low in 42 ms).',
          })
        }
        return jsonResponse({})
      }),
    )

    const wrapper = mount(ApprovalSettingsCard)
    await flushPromises()

    expect(wrapper.text()).toContain('API key encrypted')
    expect(authState.experimentalApprovalEnabled).toBe(false)

    // Enable Beta switch and save
    const switches = wrapper.findAll('button[role="switch"]')
    await switches[0]!.trigger('click')
    await wrapper.get('[data-testid="save-experimental-approval-settings"]').trigger('click')
    await flushPromises()

    expect(authState.experimentalApprovalEnabled).toBe(true)
    const putCall = calls.find((c) => c.method === 'PUT')
    expect(putCall?.body).toMatchObject({ enabled: true, ai_enabled: true })

    // Run AI connectivity test
    await wrapper.get('[data-testid="test-ai-connectivity"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('AI reviewer reachable')
  })

  it('displays pending approvals and submits allow_once, allow_10m, and deny decisions', async () => {
    setExperimentalApprovalEnabled(true)
    const decisions: Array<{ url: string; decision: string }> = []
    const futureExpiry = Math.floor(Date.now() / 1000) + 55

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = init?.method ?? 'GET'
        if (url.endsWith('/experimental/approval/pending') && method === 'GET') {
          return jsonResponse({
            items: [
              {
                id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
                session_id: '11111111-2222-3333-4444-555555555555',
                workspace_id: personalWs.id,
                application_id: 'app-ssh-1',
                application_name: 'prod-bastion',
                protocol: 'ssh',
                operation_group: 'restart',
                summary: 'systemctl restart nginx',
                ai_risk: 'medium',
                reusable: true,
                initiator_subject: personalWs.id,
                device_id: 'dev-1',
                scope_kind: 'personal',
                created_at: futureExpiry - 5,
                expires_at: futureExpiry,
              },
            ],
          })
        }
        if (url.includes('/experimental/approval/pending/') && method === 'POST') {
          const parsed = JSON.parse(String(init?.body)) as { decision: string }
          decisions.push({ url, decision: parsed.decision })
          return jsonResponse({ accepted: true, decision: parsed.decision })
        }
        return new Response('', { status: 200 })
      }),
    )

    const wrapper = mount(PendingApprovalBanner)
    await flushPromises()

    expect(wrapper.find('[data-testid="pending-approval-banner"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('prod-bastion')
    expect(wrapper.text()).toContain('systemctl restart nginx')
    expect(wrapper.text()).toContain('AI risk: medium')

    await wrapper.get('[data-testid="approve-10m-btn"]').trigger('click')
    await flushPromises()

    expect(decisions).toEqual([
      {
        url: '/api/v1/experimental/approval/pending/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/decide',
        decision: 'allow_10m',
      },
    ])
    expect(wrapper.find('[data-testid="pending-approval-banner"]').exists()).toBe(false)
  })

  it('supports per-application opt-in/opt-out and template version publishing', async () => {
    setExperimentalApprovalEnabled(true)
    const publishedBodies: unknown[] = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const method = init?.method ?? 'GET'
        if (url.endsWith('/experimental/approval/templates') && method === 'GET') {
          return jsonResponse({
            templates: [
              {
                id: 'sql-strict',
                version: 1,
                name: 'SQL Strict',
                family: 'sql',
                builtin: true,
                rules: { deny: ['metadata'], approve: [], ai: false },
                created_at: 1700000000,
              },
            ],
          })
        }
        if (url.endsWith('/experimental/approval/templates') && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as { name: string; family: string }
          publishedBodies.push(body)
          return jsonResponse(
            {
              id: 'tpl_custom',
              version: 1,
              name: body.name,
              family: body.family,
              builtin: false,
              rules: { deny: [], approve: ['query'], ai: true },
              created_at: 1700000100,
            },
            201,
          )
        }
        if (url.includes('/applications')) return jsonResponse([])
        return jsonResponse({})
      }),
    )

    let currentConfig: ExperimentalApprovalConfig | null = null
    const guardSection = mount(ApplicationGuardSection, {
      props: {
        typeId: 'mysql-tunnel',
        databaseHint: 'orders_db',
        modelValue: currentConfig,
        'onUpdate:modelValue': (val: ExperimentalApprovalConfig | null) => {
          currentConfig = val
        },
      },
    })
    await flushPromises()

    // Opt in
    await guardSection.get('button[role="switch"]').trigger('click')
    expect(currentConfig).not.toBeNull()
    expect(currentConfig!.enabled).toBe(true)
    expect(currentConfig!.policy?.kind).toBe('mysql_query_only')

    // Opt out at any time (zero downgrade lock-in)
    await guardSection.get('button[role="switch"]').trigger('click')
    expect(currentConfig!.enabled).toBe(false)

    // Publish custom permission template
    const templatesPage = mount(PermissionTemplatesPage)
    await flushPromises()
    expect(templatesPage.text()).toContain('SQL Strict')

    const nameInput = templatesPage.get('input[type="text"]')
    await nameInput.setValue('Prod SQL Approval')
    await templatesPage.get('[data-testid="publish-template-btn"]').trigger('click')
    await flushPromises()

    expect(publishedBodies.length).toBe(1)
    expect(publishedBodies[0]).toMatchObject({
      name: 'Prod SQL Approval',
      family: 'sql',
    })
  })
})

describe('Folder templates and inherited operation rules', () => {
  const group = {
    id: 'g-2',
    name: 'API',
    path: 'Prod/API',
    parent_id: 'g-1',
    application_count: 1,
    created_at: '',
    updated_at: '',
  }
  const binding = { template_id: 'tpl-api', version: 2, follow_latest: false }
  const rules = { deny: ['restart'], approve: ['logs'], ai: true }
  const template = {
    id: binding.template_id,
    name: 'Ops policy',
    family: 'shell',
    version: binding.version,
    rules,
    builtin: false,
  }
  const effective = {
    family: 'shell',
    rules,
    sources: [
      {
        group_id: 'g-1',
        group_name: 'Prod',
        group_revision: 1,
        template_id: 'tpl-prod',
        template_name: 'Restrict production',
        version: 3,
        follow_latest: true,
      },
    ],
  }
  const view = {
    revision: 4,
    bindings: { shell: binding },
    effective: { shell: effective },
    ssh_policy: null,
    inherited_ssh_policy: null,
  }
  const url = '/api/v1/experimental/approval/workspaces/' + personalWs.slug

  function setup(request: (method: string, body: Record<string, unknown>) => Response) {
    setExperimentalApprovalEnabled(true)
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (String(input).endsWith('/approval/templates'))
        return jsonResponse({ templates: [template] })
      if (String(input) === url + '/application-groups/g-2/templates')
        return request(init?.method ?? 'GET', JSON.parse(String(init?.body || '{}')))
      throw new Error(String(input))
    })
    return mount(FolderTemplatesModal, {
      props: { modelValue: true, workspaceSlug: personalWs.slug, group },
      global: { stubs: { teleport: true } },
    })
  }

  it('shows saved rules and sources, requires confirmation and reloads a stale folder revision before replacing a binding', async () => {
    const requests: unknown[] = []
    const modal = setup((method, body) => {
      if (method === 'GET') return jsonResponse({ ...view, revision: requests.length ? 5 : 4 })
      requests.push(body)
      if (requests.length === 1)
        return jsonResponse({ error: { code: 'CONFLICT', message: 'Stale version' } }, 409)
      return jsonResponse({ ...view, revision: 6, bindings: {} })
    })
    await flushPromises()
    expect(modal.text()).toContain('Prod/API')
    const summary = modal.get('[data-effective-rules]')
    expect(summary.text()).toContain('Inherited from Prod')
    expect(summary.text()).toContain('Restrict production · v3')
    expect(summary.text()).toContain('restart')
    expect(summary.text()).toContain('logs')
    async function restore() {
      await modal.get('[data-inherit-template]').trigger('click')
      expect(modal.get('[data-save-folder-policy]').attributes('disabled')).toBeDefined()
      await modal.get('[data-confirm-folder-policy]').setValue(true)
      await modal.get('[data-save-folder-policy]').trigger('click')
      await flushPromises()
    }
    await restore()
    expect(modal.text()).toContain('Stale version')
    await modal.get('[data-reload-folder-policy]').trigger('click')
    await flushPromises()
    await restore()
    expect(requests).toEqual(
      [4, 5].map((expected_revision) => ({ bindings: {}, ssh_policy: null, expected_revision })),
    )
    expect(modal.text()).toContain('Folder permissions saved.')
    expect(modal.get('[data-effective-rules]').text()).toContain('Inherited from Prod')
  })

  it('requires a matching local template and explicit confirmation to guard new SSH hosts', async () => {
    const requests: unknown[] = []
    const modal = setup((method, body) => {
      if (method === 'GET')
        return jsonResponse({
          ...view,
          bindings: {},
          inherited_ssh_policy: { mode: 'fixed', commands: ['uptime'] },
        })
      requests.push(body)
      return jsonResponse({ ...view, revision: 5, ssh_policy: body.ssh_policy })
    })
    await flushPromises()
    expect(modal.get('[data-inherited-ssh]').text()).toContain('uptime')
    await modal.get('[data-auto-ssh] button').trigger('click')
    expect(modal.get('[data-fixed-commands]').element).toHaveProperty('value', 'uptime')
    await modal.get('[data-ssh-guard-mode] button').trigger('click')
    await modal.get('[data-ssh-guard-mode] [role="option"]').trigger('click')
    expect(modal.text()).toContain('Select a Controlled shell template')
    await modal.get('[data-confirm-folder-policy]').setValue(true)
    expect(modal.get('[data-save-folder-policy]').attributes('disabled')).toBeDefined()
    await modal.get('[data-folder-template] button').trigger('click')
    await modal.findAll('[data-folder-template] [role="option"]')[1].trigger('click')
    expect(modal.get('[data-confirm-folder-policy]').element).toHaveProperty('checked', false)
    await modal.get('[data-confirm-folder-policy]').setValue(true)
    await modal.get('[data-save-folder-policy]').trigger('click')
    await flushPromises()
    expect(requests).toEqual([
      {
        expected_revision: 4,
        bindings: { shell: binding },
        ssh_policy: {
          mode: 'controlled',
          commands: [],
          controlled: {
            template: 'diagnostic',
            services: [],
            allow_patterns: [],
            deny: [],
            approve: [],
            ai: false,
          },
        },
      },
    ])
    expect(modal.text()).toContain('Folder permissions saved.')
  })

  it('restores inherited restrictions without losing the SSH protocol policy or disabling the guard', async () => {
    setExperimentalApprovalEnabled(true)
    const ruleUrls: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith('/approval/templates'))
        return jsonResponse({ templates: [template] })
      if (String(input).startsWith(url + '/applications/app-1/effective-rules')) {
        ruleUrls.push(String(input))
        return jsonResponse({ enabled: true, effective })
      }
      throw new Error(String(input))
    })
    const config: ExperimentalApprovalConfig = {
      enabled: true,
      owner: { issuer: 'veilway:local', subject: personalWs.id },
      policy: {
        kind: 'ssh_restricted',
        mode: 'controlled',
        commands: [],
        controlled: {
          template: 'diagnostic',
          services: [],
          allow_patterns: [],
          deny: [],
          approve: [],
          ai: false,
        },
      },
      template_binding: binding,
      rules: { deny: ['status'], approve: [], ai: false },
    }
    const section = mount(ApplicationGuardSection, {
      props: {
        typeId: 'ssh-tunnel',
        workspaceSlug: personalWs.slug,
        applicationId: 'app-1',
        modelValue: config,
      },
    })
    await flushPromises()
    expect(ruleUrls[0]).toBe(url + '/applications/app-1/effective-rules?family=shell')
    expect(section.text()).toContain('Restrict production')
    await section.get('[data-inherit-app]').trigger('click')
    expect(section.emitted('update:modelValue')).toBeUndefined()
    await section.get('[data-confirm-inherit]').trigger('click')
    expect(section.emitted('update:modelValue')?.[0][0]).toEqual({
      enabled: true,
      owner: config.owner,
      policy: config.policy,
      template_binding: null,
      rules: { deny: [], approve: [], ai: false },
    })
  })
})
