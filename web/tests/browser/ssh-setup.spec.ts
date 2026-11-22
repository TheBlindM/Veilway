import { expect, test } from '@playwright/test'

const savedPin = `SHA256:${'A'.repeat(43)}`
const observedPin = `SHA256:${'B'.repeat(43)}`
const name = 'SSH source'
const appId = 'ssh-source'
const base = '/api/v1/workspaces/ws-owner'
const policy = { enabled: true, max_duration_seconds: 30 }
const sshType = {
  type_id: 'ssh-tunnel',
  display_name: 'SSH',
  declaration: {
    id: 'ssh-tunnel',
    config_schema_version: 1,
    config_schema: {
      type: 'object',
      required: ['host', 'port', 'user', 'host_key_sha256'],
      properties: {
        host: { type: 'string', title: 'Host' },
        port: { type: 'integer', default: 22 },
        user: { type: 'string', title: 'SSH username' },
        host_key_sha256: { type: 'string' },
        authentication: { type: 'string', default: 'private_key' },
        route: { type: 'string' },
      },
    },
    credential_slots: [
      {
        alias: 'primary',
        display_name: 'SSH login credential',
        required: true,
        accepted_kinds: ['keypair'],
      },
      { alias: 'route_jump_0', required: false, accepted_kinds: ['keypair'] },
      { alias: 'route_proxy', required: false, accepted_kinds: ['password'] },
    ],
    network_slots: [],
    operations: [],
    ui: { field_order: [] },
  },
}

for (const viewport of [
  { width: 1200, height: 900 },
  { width: 390, height: 844 },
]) {
  test(`reviews rotated SSH trust and duplicates an owned app at ${viewport.width}px`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    const creates: Record<string, unknown>[] = []
    const discoveries: Record<string, unknown>[] = []
    const application = {
      id: appId,
      name,
      type_id: 'ssh-tunnel',
      owner_user_id: 'owner',
      config_version: 7,
      config_schema_version: 1,
      config: {
        host: 'source.example.test',
        port: 22,
        user: 'ops',
        authentication: 'private_key',
        host_key_sha256: savedPin,
        route: JSON.stringify({
          proxy: { url: 'http://relay.example.test:8080', credential_ref: 'cred_disabled' },
          jump_hosts: [
            {
              endpoint: { host: 'bastion.example.test', port: 22 },
              user: 'ops',
              authentication: 'private_key',
              credential_ref: 'cred_active',
              host_key_sha256: savedPin,
            },
          ],
        }),
      },
      credential_bindings: {
        primary: { credential_ref: 'cred_active' },
        route_proxy: { credential_ref: 'cred_disabled' },
        route_jump_0: { credential_ref: 'cred_active' },
      },
      network_bindings: {},
      operations: [],
      policy,
      created_at: '',
      updated_at: '',
      connection_state: {
        state: 'failed',
        checked_config_version: 7,
        message: 'SSH host key does not match the saved fingerprint',
        connection: { stage: 'host_key', jump: 1 },
      },
    }
    const summary = {
      id: appId,
      name,
      type_id: 'ssh-tunnel',
      owner_user_id: 'owner',
      config_version: 7,
      operations: [],
      policy,
      connection_state: 'failed',
      group_id: 'original-group',
    }
    await page.route('**/api/v1/**', (route) => {
      const path = new URL(route.request().url()).pathname
      const method = route.request().method()
      let body: unknown = []
      let status = 200
      if (path.endsWith('/auth/config'))
        body = { mode: 'local', needs_setup: false, login_url: null }
      else if (path.endsWith('/auth/session')) {
        body = {
          mode: 'local',
          authenticated: true,
          csrf_token: 'fixture-csrf',
          expires_at: '2099-01-01T00:00:00Z',
          user: {
            issuer: 'veilway:local',
            id: 'owner',
            subject: 'owner',
            role: 'user',
            display_name: 'Owner',
          },
        }
      } else if (path === '/api/v1/workspaces') {
        body = [{ id: 'personal', slug: 'ws-owner', display_name: 'Owner', role: 'owner' }]
      } else if (path.endsWith('/application-types')) body = [sshType]
      else if (path.endsWith('/credentials')) {
        body = [
          { id: 'active', name: 'Active key', kind: 'keypair', enabled: true },
          { id: 'disabled', name: 'Inactive relay', kind: 'password', enabled: false },
        ]
      } else if (path === `${base}/applications` && method === 'GET') {
        body = [
          summary,
          {
            ...summary,
            id: 'shared-ssh',
            name: 'Shared SSH',
            owner_user_id: 'other',
            shared: true,
          },
        ]
      } else if (path === `${base}/applications/${appId}`) body = application
      else if (path === `${base}/applications/shared-ssh`) {
        body = {
          ...application,
          id: 'shared-ssh',
          name: 'Shared SSH',
          owner_user_id: 'other',
          config: {},
          credential_bindings: {},
          connection_state: { state: 'failed', checked_config_version: 7, message: 'Check failed' },
        }
      } else if (path.endsWith('/applications/ssh-host-key')) {
        const request = route.request().postDataJSON()
        discoveries.push(request)
        body = { fingerprint: observedPin, route: request.route }
      } else if (path === `${base}/applications` && method === 'POST') {
        const request = route.request().postDataJSON()
        creates.push(request)
        body = {
          ...application,
          ...request,
          id: 'copied',
          config_version: 1,
          connection_state: { state: 'draft' },
        }
        status = 201
      } else if (path.endsWith('/applications/copied/check')) {
        body = {
          ...application,
          id: 'copied',
          config_version: 1,
          connection_state: { state: 'connected', checked_config_version: 1 },
        }
      }
      return route.fulfill({ status, json: body })
    })
    await page.goto('/applications')
    const actions = page.getByRole('button', { name: `More actions for ${name}` })
    await actions.click()
    await page.getByRole('button', { name: 'Edit', exact: true }).click()
    const editing = page.getByRole('dialog', { name: 'Edit application' })
    await editing.getByRole('button', { name: 'Review host key change' }).click()
    const review = editing.getByRole('region', { name: 'Review host key change' })
    await expect(review.getByText(savedPin, { exact: true })).toBeVisible()
    await expect(review.getByText(observedPin, { exact: true })).toBeVisible()
    expect(discoveries[0]).toMatchObject({
      host: 'bastion.example.test',
      route: { jump_hosts: [] },
    })
    expect(discoveries[0]).not.toHaveProperty('host_key_sha256')
    expect(await review.evaluate((panel) => panel.scrollWidth <= panel.clientWidth + 1)).toBe(true)
    await review.getByRole('button', { name: 'Cancel comparison' }).click()
    await editing.getByRole('button', { name: 'Cancel', exact: true }).click()

    await actions.click()
    await page.getByRole('button', { name: 'Duplicate', exact: true }).click()
    const copying = page.getByRole('dialog', { name: 'New application' })
    await expect(copying.getByRole('textbox', { name: 'Application name' })).toHaveValue(
      'SSH source copy',
    )
    expect(await copying.evaluate((panel) => panel.scrollWidth <= panel.clientWidth + 1)).toBe(true)
    await copying.getByRole('button', { name: 'New credential', exact: true }).click()
    const credential = page.getByRole('dialog', { name: 'Create credential' })
    const privateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\npublic test fixture'
    await credential.getByLabel('Load private key from file').setInputFiles({
      name: 'fixture-key',
      mimeType: 'text/plain',
      buffer: Buffer.from(privateKey),
    })
    await expect(credential.getByRole('textbox', { name: 'Private key', exact: true })).toHaveValue(
      privateKey,
    )
    await credential.getByLabel('Load private key from file').setInputFiles({
      name: 'fixture-key.pub',
      mimeType: 'text/plain',
      buffer: Buffer.from('ssh-ed25519 AAAAC3 fixture'),
    })
    await expect(credential.getByRole('alert')).toContainText('SSH public key')
    await expect(credential.getByRole('textbox', { name: 'Private key', exact: true })).toHaveValue(
      privateKey,
    )
    await credential.getByRole('button', { name: 'Cancel', exact: true }).click()
    await copying.getByRole('button', { name: 'Save and connect' }).click()
    await expect(copying).not.toBeVisible()
    expect(creates).toHaveLength(1)
    expect(creates[0]).toMatchObject({
      type_id: 'ssh-tunnel',
      config: { host_key_sha256: observedPin },
      credential_bindings: { primary: 'cred_active', route_jump_0: 'cred_active' },
    })
    for (const key of [
      'id',
      'group_id',
      'share_id',
      'expected_config_version',
      'connection_state',
    ]) {
      expect(creates[0]).not.toHaveProperty(key)
    }
    expect(JSON.stringify(creates[0])).not.toContain('cred_disabled')
    await page.getByRole('button', { name: 'More actions for Shared SSH' }).click()
    await expect(page.getByRole('button', { name: 'Duplicate', exact: true })).toHaveCount(0)
  })
}
