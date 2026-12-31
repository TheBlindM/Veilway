import { expect, test } from '@playwright/test'

test('map a JumpServer subtree into an existing local folder', async ({ page }) => {
  const workspace = { id: 'personal', slug: 'ws-owner', display_name: 'Owner', role: 'owner' }
  const groups = [
    { id: 'ops', name: 'Ops', path: 'Ops', depth: 1, parent_id: null, application_count: 0 },
    {
      id: 'hosts',
      name: 'Hosts',
      path: 'Ops/Hosts',
      depth: 2,
      parent_id: 'ops',
      application_count: 0,
    },
  ]
  const source = {
    id: 'jump',
    workspace_id: workspace.id,
    name: 'JumpServer',
    provider_kind: 'jumpserver',
    api_base_url: 'https://jump.example.test',
    gateway_host: 'jump.example.test',
    gateway_port: 2222,
    ssh_credential_id: 'ssh',
    access_key_credential_id: 'key',
    root_group_name: 'JumpServer',
    default_enabled: false,
    schedule_enabled: false,
    sync_in_progress: false,
    synced_application_count: 0,
    unavailable_application_count: 0,
  }
  const organization = { id: 'org', name: 'Operations' }
  const folders = [
    { id: 'prod', name: 'Production', parent_id: null, path: 'Production' },
    { id: 'api', name: 'API', parent_id: 'prod', path: 'Production/API' },
    { id: 'staging', name: 'Staging', parent_id: null, path: 'Staging' },
  ]
  const preview = {
    organization,
    matched_count: 2,
    created_count: 2,
    moved_count: 0,
    groups_created_count: 2,
    manual_override_count: 0,
    out_of_scope_count: 0,
    deactivated_count: 0,
  }
  const requests: Record<string, unknown> = {}
  await page.route('**/api/v1/**', (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname
    let body: unknown = []
    if (path.endsWith('/auth/config')) body = { mode: 'local', needs_setup: false, login_url: null }
    else if (path.endsWith('/auth/session'))
      body = {
        mode: 'local',
        authenticated: true,
        csrf_token: 'fixture',
        expires_at: '2099-01-01T00:00:00Z',
        experimental_approval_enabled: false,
        user: {
          issuer: 'veilway:local',
          subject: 'owner',
          id: 'owner',
          display_name: 'Owner',
          role: 'user',
        },
      }
    else if (path.endsWith('/workspaces')) body = [workspace]
    else if (path.endsWith('/application-groups')) body = groups
    else if (path.endsWith('/resource-sync-sources')) body = [source]
    else if (path.endsWith('/credentials'))
      body = [
        { id: 'key', name: 'API key', kind: 'access_key', enabled: true },
        { id: 'ssh', name: 'SSH key', kind: 'keypair', enabled: true },
      ]
    else if (path.endsWith('/jump/folders'))
      body = { organization, folders, continuation_token: 'discover' }
    else if (path.endsWith('/jump/preview')) {
      requests.preview = req.postDataJSON()
      body = { ...preview, continuation_token: 'confirmed' }
    } else if (path.endsWith('/jump/sync')) {
      requests.sync = req.postDataJSON()
      body = { ...preview, source, updated_count: 0, unchanged_count: 0, restored_count: 0 }
    }
    return route.fulfill({ json: body })
  })

  await page.goto('/applications')
  await page.locator('[data-open-resource-sync]').click()
  await page.locator('[data-map-folders]').click()
  const submit = page.locator('[data-run-sync-submit]')
  await submit.click()
  const upstream = page.locator('[data-mapping-source]')
  await upstream.locator('button').click()
  const sourceTree = upstream.getByRole('tree')
  const production = sourceTree.getByRole('treeitem', { name: 'Production', exact: true })
  const api = sourceTree.getByRole('treeitem', { name: 'Production/API' })
  await expect(api).toBeVisible()
  await production.locator('[data-tree-toggle]').click()
  await expect(production).toHaveAttribute('aria-expanded', 'false')
  await expect(api).toBeHidden()
  await upstream.getByRole('searchbox').fill('API')
  await expect(api).toBeVisible()
  await expect(sourceTree.getByRole('treeitem', { name: 'Staging' })).toBeHidden()
  await production.click()
  await expect(sourceTree).toBeHidden()

  const destination = page.locator('[data-mapping-destination]')
  await destination.locator('button').click()
  const localTree = destination.getByRole('tree')
  const ops = localTree.getByRole('treeitem', { name: 'Ops', exact: true })
  const hosts = localTree.getByRole('treeitem', { name: 'Ops/Hosts' })
  await ops.press('ArrowLeft')
  await expect(ops).toHaveAttribute('aria-expanded', 'false')
  await expect(hosts).toBeHidden()
  await ops.press('ArrowRight')
  await expect(hosts).toBeVisible()
  await destination.getByRole('searchbox').press('Escape')
  await expect(localTree).toBeHidden()
  await expect(destination.locator('button')).toBeFocused()
  await page.setViewportSize({ width: 390, height: 680 })
  await destination.locator('button').click()
  await expect(hosts).toBeInViewport({ ratio: 1 })
  await destination.getByRole('searchbox').fill('hosts')
  await expect(ops).toBeVisible()
  await destination.getByRole('searchbox').press('Enter')
  await expect(page.getByText('Ops/Hosts/Production', { exact: true })).toBeVisible()
  await submit.click()
  await expect(page.locator('[data-sync-preview]')).toContainText('Matched hosts')
  expect(requests.sync).toBeUndefined()
  const mapping = {
    organization_id: 'org',
    folder_mappings: [{ source_node_id: 'prod', destination_group_id: 'hosts' }],
  }
  expect(requests.preview).toMatchObject(mapping)
  await submit.click()
  await expect(page.locator('[data-sync-created-count]')).toHaveText('2')
  expect(requests.sync).toEqual({ ...mapping, auth: { mode: 'continuation', token: 'confirmed' } })
})
