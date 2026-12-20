import { expect, test } from '@playwright/test'

for (const role of ['member', 'editor'] as const) {
  test(`${role} opens the space on applications, with editing based only on the space role`, async ({
    page,
  }) => {
    const paths: string[] = []
    await page.route('**/api/v1/**', async (route) => {
      const path = new URL(route.request().url()).pathname
      paths.push(path)
      let body: unknown = []
      if (path.endsWith('/auth/config'))
        body = { mode: 'local', needs_setup: false, login_url: null }
      else if (path.endsWith('/auth/session'))
        body = {
          mode: 'local',
          authenticated: true,
          user: {
            issuer: 'veilway:local',
            id: 'editor-id',
            subject: 'editor-id',
            role: 'user',
            display_name: 'Teammate',
          },
          csrf_token: 'fixture-csrf',
          expires_at: '2099-01-01T00:00:00Z',
        }
      else if (path === '/api/v1/workspaces')
        body = [
          { id: 'personal-id', slug: 'ws-editor-id', display_name: 'Teammate', role: 'owner' },
          { id: 'team-id', slug: 'team', display_name: 'Team', role },
        ]
      else if (path === '/api/v1/application-types')
        body = [
          {
            type_id: 'ssh-tunnel',
            display_name: 'SSH',
            declaration: {
              id: 'ssh-tunnel',
              display_name: 'SSH',
              config_schema_version: 1,
              config_schema: { type: 'object', properties: {} },
              credential_slots: [],
              network_slots: [],
              operations: [],
              ui: { field_order: [] },
            },
          },
        ]
      else if (path === '/api/v1/workspaces/team/applications')
        body = [
          {
            id: 'app-1',
            name: 'Team server',
            type_id: 'ssh-tunnel',
            operations: ['ssh.connect'],
            policy: { enabled: true, max_duration_seconds: 30 },
            shared: true,
            owner_display_name: 'Owner',
            connection_state: 'connected',
          },
        ]
      else if (path.endsWith('/credentials'))
        body = [
          {
            id: 'shared',
            name: 'Team key',
            kind: 'keypair',
            enabled: true,
            material_owner_id: 'another-user',
            referenced_count: 1,
          },
        ]
      return route.fulfill({ json: body })
    })
    await page.goto('/workspaces/team')
    await expect(page.getByRole('heading', { name: 'Team', exact: true })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Team server', exact: true })).toBeVisible()
    await expect(page.getByText('ssh.connect', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Add application', exact: true })).toHaveCount(
      role === 'editor' ? 1 : 0,
    )
    await page
      .getByRole('navigation', { name: 'Main navigation' })
      .getByRole('link', { name: 'Applications', exact: true })
      .click()
    await expect(page).toHaveURL('/applications')
    await expect(
      page.getByRole('heading', { name: 'No applications yet', exact: true }),
    ).toBeVisible()
    await expect(page.getByRole('button', { name: 'New application', exact: true })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Team server', exact: true })).toHaveCount(0)
    expect(paths.some((path) => path.includes('ssh-targets') || path.includes('ssh-console'))).toBe(
      false,
    )
  })
}
