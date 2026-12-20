import { expect, test, type Locator, type Page } from '@playwright/test'
import { localAuth } from './auth-fixture'

test.use({ locale: 'zh-CN' })

async function signIn(page: Page) {
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({
        json: [{ id: 'team', slug: 'team', display_name: 'Workspaces', role: 'owner' }],
      })
    if (path.endsWith('/session-policy'))
      return route.fulfill({
        json: {
          audience: 'https://gateway.test',
          scopes: ['mcp:access', 'proxy:access'],
          max_session_ttl_minutes: 30,
        },
      })
    if (path.endsWith('/audit-events')) return route.fulfill({ json: { events: [] } })
    return route.fulfill({ json: [] })
  })
  await localAuth(page)
}

const switcher = (scope: Page | Locator) => scope.getByRole('button', { name: 'Language / 语言' })

async function chooseLanguage(page: Page, locale: 'en' | 'zh-CN', trigger = switcher(page)) {
  await trigger.click()
  await page
    .getByRole('option', { name: locale === 'en' ? 'English' : '简体中文', exact: true })
    .click()
}

test('browser language applies initially; explicit choice persists across reload and navigation', async ({
  page,
}) => {
  await signIn(page)
  await page.goto('/workspaces')
  await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN')
  await expect(page).toHaveTitle('Veilway 控制台')
  await expect(page.getByRole('heading', { name: '共享空间', exact: true })).toBeVisible()
  // A business name that equals an English UI message is still displayed verbatim.
  await expect(page.getByRole('heading', { name: 'Workspaces', level: 3 })).toBeVisible()
  await page.getByRole('searchbox').fill('Workspaces')
  await chooseLanguage(page, 'en')
  await expect(page.getByRole('searchbox')).toHaveValue('Workspaces')
  await expect(page.getByRole('heading', { name: 'Shared spaces', level: 1 })).toBeVisible()
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('lang', 'en')
  await page
    .getByRole('navigation', { name: 'Main navigation' })
    .getByRole('link', { name: 'Settings' })
    .click()
  await chooseLanguage(page, 'zh-CN', switcher(page.getByRole('main')))
  await expect(page.getByRole('heading', { name: '设置', exact: true })).toBeVisible()
  await expect(switcher(page)).toHaveCount(2)
  await expect(switcher(page).nth(0)).toHaveText('简体中文')
  await page
    .getByRole('navigation', { name: '主导航' })
    .getByRole('link', { name: '应用', exact: true })
    .click()
  await page.goto('/workspaces')
  await page.screenshot({ path: 'test-results/workspaces-zh.png', animations: 'disabled' })
})

test('another tab updates the language without losing an open dialog or its input', async ({
  page,
  context,
}) => {
  await signIn(page)
  await page.goto('/workspaces')
  await chooseLanguage(page, 'en')
  await page.getByRole('button', { name: 'New shared space' }).click()
  await page.getByRole('textbox', { name: 'Display name' }).fill('keep-my-input')
  const other = await context.newPage()
  await signIn(other)
  await other.goto('/settings')
  await chooseLanguage(other, 'zh-CN', switcher(other.getByRole('main')))
  await expect(page.getByRole('dialog', { name: '创建共享空间' })).toBeVisible()
  await expect(page.getByRole('textbox', { name: '显示名称' })).toHaveValue('keep-my-input')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: '新建共享空间' })).toBeFocused()
  await other.close()
})

test('gateway form labels, errors and configuration events use the console language', async ({
  page,
}) => {
  await signIn(page)
  await page.route('**/api/v1/application-types', (route) =>
    route.fulfill({
      json: [
        {
          type_id: 'mysql-tunnel',
          display_name: 'MySQL (native connection)',
          declaration: {
            description: 'Connect a native MySQL client through Veilway.',
            config_schema: { properties: {}, required: [] },
            credential_slots: [
              {
                alias: 'primary',
                accepted_kinds: ['password'],
                display_name: 'MySQL username and password',
              },
            ],
            ui: { field_order: [] },
          },
        },
      ],
    }),
  )
  await page.route('**/api/v1/workspaces/team/applications', (route) => {
    if (route.request().method() !== 'POST') return route.fulfill({ json: [] })
    return route.fulfill({
      status: 503,
      json: { error: { message: 'Connector temporarily unavailable' } },
    })
  })
  await page.route('**/api/v1/workspaces/team/configuration-events?*', (route) =>
    route.fulfill({
      json: {
        total: 1,
        events: [
          { id: 'event-1', action: 'management.authorized', outcome: 'success', occurred_at: 1 },
        ],
      },
    }),
  )

  await page.goto('/applications')
  await page.getByRole('button', { name: '新建应用', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: '新建应用', exact: true })
  await expect(dialog.getByRole('tab', { name: '基本', exact: true })).toBeVisible()
  await expect(dialog.getByText('MySQL 用户名和密码', { exact: true })).toBeVisible()
  const name = dialog.getByRole('textbox', { name: '应用名称' })
  await name.fill('Payments production')
  await dialog.getByRole('button', { name: '保存并连接' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('操作未完成，请重试。')
  await expect(dialog.getByText('Connector temporarily unavailable')).toBeHidden()
  await dialog.getByText('技术详情', { exact: true }).click()
  await expect(dialog.getByText('Connector temporarily unavailable')).toBeVisible()
  await expect(name).toHaveValue('Payments production')

  await page.goto('/activity')
  await expect(page.getByText('所有状态', { exact: true })).toBeVisible()
  await expect(page.getByText('管理请求已授权', { exact: true })).toBeVisible()
  await expect(page.getByText('management.authorized', { exact: true })).toHaveCount(0)
})

test('login and mobile controls remain usable in both languages', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await localAuth(page, { authenticated: false })
  await page.route('**/api/v1/auth/sign-in', (route) =>
    route.fulfill({
      status: 401,
      json: { error: { code: 'AUTH_REQUIRED', message: 'Invalid username or password' } },
    }),
  )
  await page.goto('/login')
  await page.getByRole('textbox', { name: '用户名' }).fill('admin')
  const password = page.locator('input[type="password"]')
  await password.fill('not-a-real-secret')
  await page.getByRole('button', { name: '登录', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('用户名或密码错误')
  await chooseLanguage(page, 'en')
  await expect(page.getByRole('alert')).toContainText('Invalid username or password')
  await expect(password).toHaveValue('not-a-real-secret')
  await signIn(page)
  await page.goto('/workspaces')
  await chooseLanguage(page, 'zh-CN')
  await page.getByRole('button', { name: '菜单', exact: true }).click()
  await page
    .getByRole('navigation', { name: '移动端导航' })
    .getByRole('link', { name: '设置' })
    .click()
  await expect(page.getByRole('radio', { name: '跟随系统' })).toBeChecked()
  await expect(page.getByRole('heading', { name: '设置', exact: true })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  await page.screenshot({ path: 'test-results/settings-zh-mobile.png', animations: 'disabled' })
})

test('unsupported saved values fall back to the browser and blocked storage still allows switching', async ({
  page,
}) => {
  await page.addInitScript(() => {
    try {
      localStorage.setItem('veilway.locale', 'unsupported')
    } catch {
      /* Storage can be blocked on reload below. */
    }
  })
  await localAuth(page, { authenticated: false })
  await page.goto('/login')
  await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN')
  await page.addInitScript(() =>
    Object.defineProperty(window, 'localStorage', {
      get() {
        throw new DOMException('Blocked', 'SecurityError')
      },
    }),
  )
  await page.reload()
  await chooseLanguage(page, 'en')
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  await chooseLanguage(page, 'zh-CN')
  await expect(page.getByRole('button', { name: '登录', exact: true })).toBeVisible()
})
