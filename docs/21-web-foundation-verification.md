# Vue 控制台基础验收（2026-10-09）

对应任务：P7-01、P7-02，P7-07 外观设置，P7-09 基础状态与交互。
完整原始任务仍按 [原生连接运行说明](84-native-connection-operations.md) 跟踪。

## 实现

- 保留 Vue 3、现有 cyan 控制台风格和自建组件。没有引入 React 或第三方 UI 组件库。
- `web/src/lib/theme.ts` 实现 light/dark/system；系统模式实时跟随设备，用户选择只把
  非敏感枚举写入 localStorage。`index.html` 在首屏绘制前应用主题，避免颜色闪烁。
- `web/src/styles/main.css` 提供 surface/ink/muted/accent/status 语义 token；既有页面的
  hard-coded zinc 文本改为语义色，保证两种主题都能阅读。减少动态效果遵守系统设置。
- `/settings` 提供实际生效的外观选择；不添加依赖未实现 API 的假 Dashboard/Accounts。
- `App.vue` 桌面侧栏与窄屏导航弹窗、skip link、sign out。首次 lazy route 完成后才 mount，
  避免初始路由完成事件关闭用户刚打开的菜单。
- API 请求返回 401 时清除当次旧 token，跳回登录并保留安全的站内目的地。403 权限拒绝
  留在页面。较旧请求的 401 不能使用户刚换得的新 token 失效。令牌仍只在 sessionStorage/
  内存中，localStorage 只保存主题；本改动不把静态管理员 token 变成生产身份方案。

基础组件位于 `web/src/components/base/`：

| 组件 | 交互与无障碍契约 |
|---|---|
| BaseButton | 原生 button、disabled/loading、aria-busy、明确 button/submit 类型 |
| BaseInput / BaseTextarea | label/id、hint/error describedby、invalid/required、透传原生属性 |
| BaseSwitch | role=switch、checked、label 点击与 Space/Enter、disabled |
| BaseCheckbox | 原生 checkbox、mixed/indeterminate、label/hint、disabled |
| BaseCard | 标题、actions、内容插槽 |
| BaseModal | 原生 dialog/showModal、标题/描述、Tab/Shift+Tab 循环、Escape、返回 opener 焦点 |
| BasePopover | 受控展开、ArrowDown 初始焦点、Escape 返回、外部点击/焦点离开关闭 |
| BaseSegmented | 原生 radio group、共享 name、方向键、disabled option、可见 focus |
| BaseTag / StatusTag | 语义 tone 与原业务状态标签 |
| BasePagination | 页码/总数、边界和 loading 禁用、结果变化 live 文本 |
| BaseSkeleton | 单一 loading status，装饰行 aria-hidden，遵守 reduced motion |
| BaseColorPicker | 原生颜色面板及可键入 hex，非法文本不发出 model 更新，提供纠错说明 |

## 测试方法与真实发现

`web/tests/unit/` 使用 Vitest + Vue Test Utils + jsdom：16 项测试覆盖 label/错误关联、
disabled/loading、switch/mixed checkbox、radio 分组、分页边界、无效颜色拒绝，
以及 401、403、旧请求竞态与安全 return URL。

`web/tests/browser/foundation.spec.ts` 在真实 Chromium 中执行 7 项：

1. light/dark/system 切换、刷新持久化、系统动态变化；确认 token 不写 localStorage。
2. radio 方向键切换，亮/暗主题次要正文与背景对比度均至少 4.5:1。
3. 375×812 导航、Escape、opener 焦点恢复、路由切换关闭和无水平溢出。
4. 401 → 清除 sessionStorage → 显示过期说明 → 重新登录 → 返回原页面 → 登出。
5. 403 显示权限错误并保留已登录凭据。
6. dialog 自动聚焦、连续 Tab 不逃逸、Escape 关闭后返回 opener。
7. Popover、switch、checkbox、radio（跳过 disabled option）、分页的纯键盘操作。

测试先暴露隐藏 radio 点击命中不稳定、原生 modal 最末端 Tab 可暂时离开内容，
随后修正为覆盖可点击区域的透明 radio 和明确的循环焦点处理。首屏移动菜单测试与
截图检查还发现 lazy route 初始化竞态；已通过 router.isReady 后 mount 修复。
这些问题没有通过扩大超时或强制点击掩盖。

浏览器测试只在测试进程中拦截 API。组件测试入口位于 `web/tests/fixtures/`，
不在生产 router 中，也不进入 Vite 生产构建。它们证明浏览器/UI 行为，
不冒充后端认证、数据库或完整业务 E2E。

## 可复现命令与结果

前端固定 `pnpm@11.22.0`，Node >=24；本机 Node 26.3.1。CI 可使用 Node 24。

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web exec playwright install --with-deps chromium
pnpm --dir web lint
pnpm --dir web format:check
pnpm --dir web typecheck
pnpm --dir web test
pnpm --dir web build
CI=1 pnpm --dir web test:e2e --retries=0
```

本次本机结果：ESLint、Prettier format:check 和 TypeScript 通过；16 单测通过；生产 build 通过（63 modules）；
干净启动 Vite 的 CI 模式、2 workers、零重试 Chromium 测试 **7 passed / 0 failed**（6.3 秒）。
Playwright 自动启停测试服务器，未修改或启停 Rust/数据库服务。

后续真实 Linux Docker 的 clean install 发现 esbuild 构建脚本被拒绝，不能由本机缓存安装
推断 clean build 成功。`web/pnpm-workspace.yaml` 现以 `allowBuilds: { esbuild: true }`
只放行 Vite 所需的 esbuild 安装脚本；其他依赖脚本不获得通用放行。
Docker 依赖阶段同时复制该文件后，Linux arm64 / Node 24 的 clean image build 与容器 smoke 已通过；
该独立证据见[交付验收](22-startup-and-delivery-verification.md)，不由本机缓存构建推断。

已查看 `web/test-results/settings-light.png`、`settings-dark.png`、`settings-mobile.png`，
确认主题选中状态、字体/边界及窄屏排版；这些是运行产物，可由测试重建。

## 保留范围

本次完成基础组件清单和指定 UI 基础。尚未完成：生产 OIDC/JWT 管理身份、
server-state query composables、Accounts/Groups/Dashboard、Usage 分页和 metrics、
系统参数/节点健康设置、所有 feature 的七类状态、Rust 到浏览器的完整业务 E2E、
跨浏览器/完整屏幕阅读器/a11y 审计。P7 与整个项目继续按完整账本实施。
