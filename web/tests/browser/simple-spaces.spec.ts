import { expect, test } from '@playwright/test'

for (const role of ['member', 'editor'] as const) {
  test(`${role} opens the space on applications, with editing based only on the space role`, async ({
    page,
  }) => {
    let app = {
      id: 'app-1',
      name: 'Team server',
      host: 'team.internal',
      port: 22,
      user: 'developer',
      authentication: 'private_key',
      credential_ref: 'cred_shared',
      host_key_sha256: '',
      image_repo_allowlist: [],
      connection_route: { proxy: null, jump_hosts: [] },
      console_state: {
        version: 1,
        phase: 'ready',
        check_status: 'passed',
        fingerprint: '',
        checked_at: 1700000000,
        error: null,
      },
    }
    const updates: Record<string, unknown>[] = []
    const paths: string[] = []
    await page.route('**/api/v1/**', async (route) => {
      const path = new URL(route.request().url()).pathname
      paths.push(path)
      const method = route.request().method()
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
      else if (path === '/api/v1/workspaces/team/applications')
        body = [
          {
            id: app.id,
            name: app.name,
            type_id: 'ssh',

            operations: ['ssh.exec'],
            policy: { enabled: true, max_duration_seconds: 30 },
          },
        ]
      else if (path === '/api/v1/workspaces/team/ssh-console') body = [app]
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
      else if (path.endsWith('/ssh-targets/Team%20server') && method === 'PUT') {
        const update = route.request().postDataJSON()
        updates.push(update)
        app = { ...app, ...update }
        body = app
      } else if (path.endsWith('/check')) body = app.console_state
      return route.fulfill({ json: body })
    })
    await page.goto('/workspaces/team')
    await expect(page.getByRole('heading', { name: 'Team', exact: true })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Team server', exact: true })).toBeVisible()
    await expect(page.getByText('ssh.exec', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Add application', exact: true })).toHaveCount(
      role === 'editor' ? 1 : 0,
    )
    await page.locator('.application-card').click()
    await expect(page.getByRole('button', { name: 'Request connection change' })).toHaveCount(0)
    const edit = page.getByRole('button', { name: 'Edit application', exact: true })
    if (role === 'member') {
      await expect(edit).toHaveCount(0)
    } else {
      await edit.click()
      const form = page.getByRole('dialog', { name: 'Edit application', exact: true })
      await expect(form.getByRole('textbox', { name: 'Host', exact: true })).toBeEditable()
      await form.getByRole('textbox', { name: 'Host', exact: true }).fill('updated.internal')
      await form.getByRole('button', { name: 'Save and check', exact: true }).click()
      await expect(form).not.toBeVisible()
      expect(updates).toHaveLength(1)
      expect(updates[0]).toMatchObject({ host: 'updated.internal', credential_ref: 'cred_shared' })
    }
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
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
    expect(
      paths.some((path) => path.includes('ssh-connection-proposals') || path.includes('/members/')),
    ).toBe(false)
  })
}
