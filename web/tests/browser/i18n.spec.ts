import { expect, test, type Page } from '@playwright/test'
import { bootstrapAuth } from './auth-fixture'

test.use({ locale: 'zh-CN' })

async function signIn(page: Page) {
  await page.addInitScript(() => sessionStorage.setItem('veilway.admin_token', 'language-fixture'))
  await page.route('**/api/v1/**', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/workspaces'))
      return route.fulfill({ json: [{ id: 'team', slug: 'team', display_name: 'Workspaces' }] })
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
  await bootstrapAuth(page)
}

const switcher = (page: Page) => page.getByRole('combobox', { name: 'Language / 语言' })

test('browser language applies initially; explicit choice persists across reload and navigation', async ({
  page,
}) => {
  await signIn(page)
  await page.goto('/workspaces')
  await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN')
  await expect(page).toHaveTitle('Veilway 控制台')
  await expect(page.getByRole('heading', { name: '工作区', exact: true })).toBeVisible()
  // A business name that equals an English UI message is still displayed verbatim.
  await expect(page.getByRole('heading', { name: 'Workspaces', level: 3 })).toBeVisible()
  await page.getByRole('searchbox').fill('Workspaces')
  await switcher(page).selectOption('en')
  await expect(page.getByRole('searchbox')).toHaveValue('Workspaces')
  await expect(page.getByRole('heading', { name: 'Workspaces', level: 1 })).toBeVisible()
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('lang', 'en')
  await page
    .getByRole('navigation', { name: 'Main navigation' })
    .getByRole('link', { name: 'Settings' })
    .click()
  const settingsLanguage = page.getByRole('main').getByRole('combobox', { name: 'Language / 语言' })
  await settingsLanguage.selectOption('zh-CN')
  await expect(page.getByRole('heading', { name: '设置', exact: true })).toBeVisible()
  await expect(switcher(page)).toHaveCount(2)
  await expect(switcher(page).nth(0)).toHaveValue('zh-CN')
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
  await switcher(page).selectOption('en')
  await page.getByRole('button', { name: 'New workspace' }).click()
  await page.getByRole('textbox', { name: 'Slug', exact: true }).fill('keep-my-input')
  const other = await context.newPage()
  await signIn(other)
  await other.goto('/settings')
  await other
    .getByRole('main')
    .getByRole('combobox', { name: 'Language / 语言' })
    .selectOption('zh-CN')
  await expect(page.getByRole('dialog', { name: '创建工作区' })).toBeVisible()
  await expect(page.getByRole('textbox', { name: '标识', exact: true })).toHaveValue(
    'keep-my-input',
  )
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: '新建工作区' })).toBeFocused()
  await other.close()
})

test('feature forms, local validation and confirmation dialogs switch along with navigation', async ({
  page,
}) => {
  await signIn(page)
  await page.route('**/api/v1/workspaces/team/capabilities', (route) =>
    route.fulfill({
      json: [
        {
          id: 'grant-1',
          tool_patterns: ['customer.summary.read'],
          rate_limit_per_minute: 10,
          revoked_at: null,
          expires_at: '2099-01-01T00:00:00Z',
        },
      ],
    }),
  )
  await page.goto('/workspaces/team')
  await expect(page.getByRole('heading', { name: '设备', exact: true })).toBeVisible()
  await expect(page.getByRole('heading', { name: '代理规则', exact: true })).toBeVisible()
  await expect(page.getByText('每分钟 10 次调用', { exact: false })).toBeVisible()
  await page.getByLabel('每分钟调用数', { exact: true }).fill('1.5')
  await page.getByRole('button', { name: '授权', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('请输入 1 至 4294967295 之间的整数')
  await switcher(page).selectOption('en')
  await expect(page.getByRole('alert')).toContainText('Enter a whole number')
  await expect(page.getByLabel('Calls per minute')).toHaveValue('1.5')
  await switcher(page).selectOption('zh-CN')
  await page.getByRole('button', { name: '撤销', exact: true }).click()
  await expect(page.getByRole('dialog', { name: '撤销能力授权' })).toContainText(
    '其他授权仍可能允许执行',
  )
  await page.getByRole('button', { name: '取消', exact: true }).click()
  await page.getByRole('button', { name: '新建目标' }).click()
  await expect(page.getByRole('group', { name: '连接路由' })).toBeVisible()
  await page.getByRole('button', { name: '添加 SSH 跳板（0/4）' }).click()
  await expect(page.getByRole('textbox', { name: '跳板主机', exact: true })).toBeVisible()
  await page.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '插件' }).click()
  await expect(page.getByRole('heading', { name: '应用插件' })).toBeVisible()
  await page.getByRole('button', { name: '注册清单' }).click()
  await expect(page.getByRole('button', { name: '校验并注册' })).toBeVisible()
  await page.getByLabel('插件清单 JSON', { exact: true }).fill('{')
  await page.getByRole('button', { name: '校验并注册' }).click()
  await expect(page.getByText('JSON 格式无效：', { exact: false })).toBeVisible()
  await switcher(page).selectOption('en')
  await expect(page.getByText('Invalid JSON:', { exact: false })).toBeVisible()
  await switcher(page).selectOption('zh-CN')
  await page.goto('/workspaces/team/usage')
  await expect(page.getByRole('heading', { name: '用量与审计' })).toBeVisible()
  await expect(page.getByText('暂无调用记录')).toBeVisible()
})

test('login and mobile controls remain usable in both languages', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await bootstrapAuth(page)
  await page.goto('/login?error=access_denied')
  await expect(page.getByRole('alert')).toContainText('你的账号无权访问')
  await page.getByRole('textbox', { name: '管理员令牌', exact: true }).fill('not-a-real-secret')
  await switcher(page).selectOption('en')
  await expect(page.getByRole('alert')).toContainText('Your account does not have access')
  await expect(page.getByRole('textbox', { name: 'Admin token', exact: true })).toHaveValue(
    'not-a-real-secret',
  )
  await signIn(page)
  await page.goto('/workspaces')
  await switcher(page).selectOption('zh-CN')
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
  await bootstrapAuth(page)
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
  await switcher(page).selectOption('en')
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  await switcher(page).selectOption('zh-CN')
  await expect(page.getByRole('button', { name: '登录', exact: true })).toBeVisible()
})
