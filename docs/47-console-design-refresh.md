# 控制台视觉调整（2026-10-09）

参考 [codex-proxy-ui](https://github.com/zyycn/codex-proxy-ui) v0.3.2（83c9202）
的 relay-blue 主题、轻量卡片、统一控件尺寸和页面标题层级，在 Veilway 现有 Vue 组件上实现。
没有增加运行时依赖。主题集中在 `web/src/styles/main.css`，亮色为蓝灰背景、白色卡片和蓝色操作，
暗色为石墨蓝表面；保留 light/dark/system 偏好及减少动态效果支持。

## 调整范围

- 侧栏使用图标、选中背景与管理员入口；顶部显示当前位置，并可直接切换亮暗主题。
- 新增 BaseIcon、BasePageHeader；统一 BaseCard、BaseButton、BaseInput、BaseTextarea、EmptyState。
- 工作区采用卡片列表，支持名称/slug 搜索、无匹配状态、清空搜索及失败重试。
- 创建工作区使用现有原生 dialog 组件，保留焦点管理和 Escape；创建成功清空筛选以显示新条目。
- 设置使用三个实际可操作的主题预览；仍是原生 radio，保留方向键操作。
- 登录、工作区详情、插件和审计页采用一致的页头及容器尺度。
- 首页工作区数量来自 API；无模拟指标或生产演示数据。API、认证和权限逻辑沿用现有实现。

## 验证

- `pnpm --dir web typecheck`、`lint`、`format:check`、`build` 通过。
- `pnpm --dir web test`：59 项单元测试通过。
- `pnpm --dir web test:e2e --workers=2`：21 项 Chromium 测试通过，包含新增的搜索、创建弹窗、
  顶栏主题切换和 375px 布局验证，以及既有认证、CSRF、密钥、配额和授权撤销回归。
- 登录页测试原先固定断言旧暗色主题的青色按钮，现更新为新版暗色蓝色按钮。
- 已检查 `web/test-results/` 中工作区、设置、登录页的亮暗主题及手机截图，另检查密钥表单的手机截图。

浏览器测试使用被拦截的 API 和测试数据，截图中的示例工作区仅存在于测试中。
这些结果验证前端行为，不代表重新验证真实后端、OIDC 服务或部署环境。
