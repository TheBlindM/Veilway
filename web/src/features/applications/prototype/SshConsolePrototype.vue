<!-- THROWAWAY: can a developer manage reusable SSH credentials and Agent access without navigating internal auth configuration?
Three structural layouts at /prototype/ssh-console?variant=A|B|C. Local fake data only; no API/SSH mutations.
The existing production page cannot host this cross-page state simulation without confusing real access and prototype access. -->
<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BaseIcon from '../../../components/base/BaseIcon.vue'
import BaseModal from '../../../components/base/BaseModal.vue'
import PrototypeSwitcher from '../../../components/base/PrototypeSwitcher.vue'
import SshCardsPrototype from './SshCardsPrototype.vue'
import SshTablePrototype from './SshTablePrototype.vue'
import SshFocusPrototype from './SshFocusPrototype.vue'
import {
  examples,
  kindLabels,
  statusLabels,
  type DemoCredential,
  type DemoSshApplication,
  type DemoAgent,
} from './ssh-console-model'
import './ssh-console-prototype.css'

const route = useRoute()
const router = useRouter()
const seed = examples()
const applications = ref(seed.applications)
const credentials = ref(seed.credentials)
const agents = ref(seed.agents)
const workspace = ref('dev')
const section = ref('applications')
const query = ref('')
const notice = ref('')
const scenario = ref('success')
const variants = ['A', 'B', 'C'] as const
const variant = computed(() => variants.find((v) => v === route.query.variant) ?? 'A')
const variantLabels = { A: '卡片总览', B: '紧凑列表', C: '分栏详情' }
const navigation = [
  { id: 'applications', label: '应用', icon: 'grid' },
  { id: 'credentials', label: '凭证', icon: 'key' },
  { id: 'agents', label: 'Agent 接入', icon: 'monitor' },
  { id: 'activity', label: '访问记录', icon: 'activity' },
  { id: 'settings', label: '设置', icon: 'settings' },
] as const
const currentLabel = computed(() => navigation.find((n) => n.id === section.value)?.label)
const scopedApps = computed(() => applications.value.filter((a) => a.workspace === workspace.value))
const filteredApps = computed(() =>
  scopedApps.value.filter((a) =>
    `${a.name} ${a.host} ${a.user}`.toLowerCase().includes(query.value.toLowerCase().trim()),
  ),
)
const scopedCreds = computed(() => credentials.value.filter((c) => c.workspace === workspace.value))
const sshCreds = computed(() =>
  scopedCreds.value.filter((c) => c.kind === 'keypair' || c.kind === 'password'),
)
const scopedAgents = computed(() => agents.value.filter((a) => a.workspace === workspace.value))
const events = ref<
  { id: number; workspace: string; time: string; subject: string; action: string; result: string }[]
>([])
const scopedEvents = computed(() => events.value.filter((e) => e.workspace === workspace.value))
let sequence = 0
let checkTimer: number | undefined
let checkingApp: DemoSshApplication | undefined
function identifier() {
  return `demo-${++sequence}`
}
function record(subject: string, action: string, result: string) {
  events.value.unshift({
    id: ++sequence,
    workspace: workspace.value,
    time: new Date().toLocaleTimeString('zh-CN'),
    subject,
    action,
    result,
  })
}
function credentialName(id: string) {
  return credentials.value.find((c) => c.id === id)?.name ?? '未选择凭证'
}
function references(id: string) {
  return applications.value.filter((a) => a.credential === id)
}
function authorizedAgents(id: string) {
  return agents.value.filter(
    (a) => a.workspace === workspace.value && a.status !== 'revoked' && a.apps.includes(id),
  )
}
function stepVariant(direction: number) {
  const next =
    variants[(variants.indexOf(variant.value) + direction + variants.length) % variants.length]
  void router.replace({ query: { ...route.query, variant: next } })
}

const selectedId = ref('')
const selected = computed(() => scopedApps.value.find((a) => a.id === selectedId.value))
const detailOpen = ref(false)
const editorOpen = ref(false)
const draft = ref<DemoSshApplication>(blankApp())
const credentialMode = ref('existing')
const inlineName = ref('')
const inlineKind = ref<'password' | 'keypair'>('keypair')
const inlineMaterial = ref('DEMO-MATERIAL-ONLY')
const credentialEditorOpen = ref(false)
const credentialDraft = ref<DemoCredential>({
  id: '',
  workspace: 'dev',
  name: '',
  kind: 'keypair',
  revision: 1,
})
const credentialMaterial = ref('DEMO-MATERIAL-ONLY')
const credentialDetailOpen = ref(false)
const credentialId = ref('')
const selectedCredential = computed(() =>
  scopedCreds.value.find((c) => c.id === credentialId.value),
)
const revealed = ref(false)
const agentOpen = ref(false)
const agentId = ref('')
const agentName = ref('')
const grantApps = ref<string[]>([])
const expiryDays = ref('')
const configVisible = ref(false)
const currentAgent = computed(() => scopedAgents.value.find((a) => a.id === agentId.value))
const configText = computed(() =>
  JSON.stringify(
    {
      prototype: true,
      note: '演示配置，不可用于真实接入',
      connection: currentAgent.value?.id,
      server: 'Veilway',
    },
    null,
    2,
  ),
)
const command = ref('uname -a')
const callingAgent = ref('')
const output = ref('')
const confirmationOpen = ref(false)
const confirmationTitle = ref('')
const confirmationMessage = ref('')
let confirmationAction: (() => void) | undefined
function confirm(title: string, message: string, action: () => void) {
  confirmationTitle.value = title
  confirmationMessage.value = message
  confirmationAction = action
  confirmationOpen.value = true
}
function acceptConfirmation() {
  confirmationAction?.()
  confirmationOpen.value = false
  confirmationAction = undefined
}
function blankApp(): DemoSshApplication {
  return {
    id: '',
    workspace: workspace.value,
    name: '',
    host: '',
    port: 22,
    user: 'developer',
    credential: '',
    status: 'draft',
    check: 'never',
    fingerprint: '',
    error: '',
  }
}
function inspect(id: string) {
  selectedId.value = id
  output.value = ''
  command.value = 'uname -a'
  callingAgent.value = scopedAgents.value.find((a) => a.status === 'active')?.id ?? ''
  detailOpen.value = true
}
function edit(app?: DemoSshApplication) {
  notice.value = ''
  draft.value = app ? { ...app } : blankApp()
  if (!app) draft.value.credential = sshCreds.value[0]?.id ?? ''
  credentialMode.value = sshCreds.value.length ? 'existing' : 'new'
  inlineName.value = ''
  inlineMaterial.value = 'DEMO-MATERIAL-ONLY'
  detailOpen.value = false
  editorOpen.value = true
}
function check(app: DemoSshApplication) {
  const stored = applications.value.find((a) => a.id === app.id)
  if (!stored) return
  app = stored
  if (app.check === 'checking') return
  if (checkTimer !== undefined) window.clearTimeout(checkTimer)
  if (checkingApp?.check === 'checking') checkingApp.check = 'never'
  checkingApp = app
  app.check = 'checking'
  app.error = ''
  const savedScenario = scenario.value
  checkTimer = window.setTimeout(() => {
    checkTimer = undefined
    checkingApp = undefined
    if (applications.value.find((a) => a.id === app.id) !== app) return
    if (app.workspace !== workspace.value) {
      app.check = 'never'
      return
    }
    if (savedScenario === 'network') {
      app.check = 'failed'
      app.error = '地址不可达。检查主机地址、端口和网络后重试。'
    } else if (savedScenario === 'host_changed' && app.fingerprint) {
      app.check = 'failed'
      app.error = '主机身份已变化，连接已停止。核实重装或换钥后更新信任。'
    } else {
      if (!app.fingerprint) app.fingerprint = `SHA256:DEMO-${app.id}-first-trust`
      if (savedScenario === 'auth') {
        app.check = 'failed'
        app.error = '登录认证失败。检查账号，或选择另一份凭证后重试。'
      } else {
        app.check = 'passed'
        if (app.status === 'draft') app.status = 'ready'
      }
    }
    record(
      app.name,
      '检测连接',
      app.error ||
        (app.status === 'review' ? '检测通过，等待确认恢复访问' : '检测通过，主机指纹已记录'),
    )
    notice.value =
      app.error ||
      (app.status === 'review'
        ? '新连接检测通过。请确认恢复原有 Agent 访问。'
        : '检测通过。现在可以选择 Agent 并授予访问。')
  }, 450)
}
function saveAndCheck() {
  const previous = applications.value.find((a) => a.id === draft.value.id)
  const app = {
    ...draft.value,
    name: draft.value.name.trim(),
    host: draft.value.host.trim(),
    user: draft.value.user.trim(),
  }
  if (!app.name || !app.host || !app.user) return
  if (credentialMode.value === 'new') {
    const name = inlineName.value.trim() || `${app.name}登录凭证`
    if (scopedCreds.value.some((c) => c.name === name)) {
      notice.value = '凭证名称已存在，请修改名称或选择已有凭证。'
      return
    }
    const cred = {
      id: identifier(),
      workspace: workspace.value,
      name,
      kind: inlineKind.value,
      revision: 1,
    }
    credentials.value.push(cred)
    app.credential = cred.id
  }
  if (!sshCreds.value.some((c) => c.id === app.credential)) return
  const identityChanged =
    previous &&
    (previous.host !== app.host || previous.port !== app.port || previous.user !== app.user)
  if (identityChanged) {
    app.status = previous.status === 'draft' ? 'draft' : 'review'
    if (previous.host !== app.host || previous.port !== app.port) app.fingerprint = ''
  }
  app.check = 'never'
  app.error = ''
  if (!app.id) {
    app.id = identifier()
    applications.value.push(app)
  } else applications.value = applications.value.map((a) => (a.id === app.id ? app : a))
  record(
    app.name,
    '保存应用',
    identityChanged ? '连接身份变更，新的 Agent 调用已暂停' : '配置已保存',
  )
  inlineMaterial.value = ''
  editorOpen.value = false
  query.value = ''
  inspect(app.id)
  check(app)
}
function restore(app: DemoSshApplication) {
  confirm(
    '确认恢复访问',
    `将允许 ${
      authorizedAgents(app.id)
        .map((a) => a.name)
        .join('、') || '原有获授权 Agent'
    } 使用 ${app.user}@${app.host}。已有 MCP 配置继续复用。`,
    () => {
      if (app.check !== 'passed') return
      app.status = 'ready'
      record(app.name, '恢复应用访问', '管理员确认恢复仍有效的原有授权')
      notice.value = '访问已恢复。'
    },
  )
}
function updateTrust(app: DemoSshApplication) {
  confirm(
    '更新主机信任',
    `确认已核实 ${app.host} 的重装或换钥。原指纹：${app.fingerprint}。演示将更新指纹并重新检测。`,
    () => {
      app.fingerprint = `SHA256:DEMO-${app.id}-updated-trust`
      app.status = app.status === 'draft' ? 'draft' : 'review'
      scenario.value = 'success'
      record(app.name, '更新主机信任', '管理员明确更新，访问等待复核')
      check(app)
    },
  )
}
function deleteApp(app: DemoSshApplication) {
  confirm(
    '删除应用',
    `删除「${app.name}」并从 Agent 的可用应用中移除。登录凭证仍保留在凭证库。`,
    () => {
      applications.value = applications.value.filter((a) => a.id !== app.id)
      agents.value.forEach((a) => {
        a.apps = a.apps.filter((id) => id !== app.id)
      })
      detailOpen.value = false
      record(app.name, '删除应用', '应用已移除，凭证保留')
    },
  )
}
function openCredential(credential?: DemoCredential) {
  notice.value = ''
  credentialDraft.value = credential
    ? { ...credential }
    : { id: '', workspace: workspace.value, name: '', kind: 'keypair', revision: 1 }
  credentialMaterial.value = 'DEMO-MATERIAL-ONLY'
  credentialEditorOpen.value = true
}
function saveCredential() {
  const cred = { ...credentialDraft.value, name: credentialDraft.value.name.trim() }
  if (!cred.name) return
  if (scopedCreds.value.some((c) => c.id !== cred.id && c.name === cred.name)) {
    notice.value = '此工作区已有同名凭证，请使用另一个名称。'
    return
  }
  if (cred.id) {
    cred.revision += 1
    credentials.value = credentials.value.map((c) => (c.id === cred.id ? cred : c))
  } else {
    cred.id = identifier()
    credentials.value.push(cred)
  }
  record(
    cred.name,
    credentialDraft.value.id ? '轮换凭证' : '创建凭证',
    `关联应用沿用绑定 · 材料版本 ${cred.revision}`,
  )
  credentialMaterial.value = ''
  credentialEditorOpen.value = false
  notice.value = '凭证已保存，关联应用沿用绑定。'
}
function inspectCredential(id: string) {
  credentialId.value = id
  revealed.value = false
  credentialDetailOpen.value = true
}
function navigate(id: string) {
  section.value = id
  query.value = ''
}
function goToApplication(id: string) {
  credentialDetailOpen.value = false
  section.value = 'applications'
  inspect(id)
}
function goToCredential(id: string) {
  detailOpen.value = false
  section.value = 'credentials'
  inspectCredential(id)
}
function editCurrentCredential() {
  const credential = selectedCredential.value
  if (!credential) return
  credentialDetailOpen.value = false
  openCredential(credential)
}
function revealCredential() {
  const cred = selectedCredential.value
  if (!cred) return
  confirm('查看凭证明文', '此操作会记录管理员查看事件。原型只展示固定演示材料。', () => {
    revealed.value = true
    record(cred.name, 'credential.reveal', '管理员显式查看演示材料')
  })
}
function deleteCredential(cred: DemoCredential) {
  if (references(cred.id).length) {
    notice.value = `无法删除：${references(cred.id)
      .map((a) => a.name)
      .join('、')} 正在使用此凭证。`
    return
  }
  confirm('删除凭证', `删除未被引用的「${cred.name}」。`, () => {
    credentials.value = credentials.value.filter((c) => c.id !== cred.id)
    credentialDetailOpen.value = false
    record(cred.name, '删除凭证', '无引用，已删除')
  })
}
function openAgent(agent?: DemoAgent, appId?: string) {
  notice.value = ''
  detailOpen.value = false
  agentId.value = agent?.id ?? ''
  agentName.value = agent?.name ?? ''
  grantApps.value = agent ? [...agent.apps] : appId ? [appId] : []
  expiryDays.value = ''
  configVisible.value = Boolean(agent?.status === 'pending')
  agentOpen.value = true
}
function chooseAgent() {
  const agent = scopedAgents.value.find((a) => a.id === agentId.value)
  agentName.value = agent?.name ?? ''
  grantApps.value = agent ? [...agent.apps] : []
}
function saveAgent() {
  if (!agentName.value.trim() || !grantApps.value.length) return
  const previous = currentAgent.value
  if (previous?.status === 'revoked') return
  const allowed = new Set(
    scopedApps.value.filter((a) => a.status === 'ready' && a.check === 'passed').map((a) => a.id),
  )
  const appIds = grantApps.value.filter((id) => allowed.has(id) || previous?.apps.includes(id))
  const agent: DemoAgent = {
    id: previous?.id ?? identifier(),
    workspace: workspace.value,
    name: agentName.value.trim(),
    apps: appIds,
    status: previous?.status ?? 'pending',
    expires: previous?.expires ?? null,
  }
  if (!previous && expiryDays.value)
    agent.expires = new Date(Date.now() + Number(expiryDays.value) * 86400000).toLocaleDateString(
      'zh-CN',
    )
  if (previous) agents.value = agents.value.map((a) => (a.id === agent.id ? agent : a))
  else agents.value.push(agent)
  agentId.value = agent.id
  record(
    agent.name,
    '授予应用访问',
    `${appIds.length} 个应用 · ${agent.expires ? `到期 ${agent.expires}` : '直到主动撤销'}`,
  )
  if (previous?.status === 'active') {
    agentOpen.value = false
    notice.value = '可用应用已更新，无需重新复制 MCP 配置。'
  } else configVisible.value = true
}
function simulateInstall() {
  if (!currentAgent.value || currentAgent.value.status !== 'pending') return
  currentAgent.value.status = 'active'
  record(currentAgent.value.name, '首次接入', '模拟客户端完成注册与连接')
  agentOpen.value = false
  notice.value = '演示：客户端已接入。'
}
function revoke(agent: DemoAgent) {
  confirm('撤销 Agent 访问', `「${agent.name}」后续调用将被拒绝，保留接入历史。`, () => {
    agent.status = 'revoked'
    record(agent.name, '撤销访问', '后续请求拒绝')
    agentOpen.value = false
  })
}
async function copyText(value: string) {
  try {
    await navigator.clipboard.writeText(value)
    notice.value = '演示内容已复制。'
  } catch {
    notice.value = '无法访问剪贴板，请手动选择内容复制。'
  }
}
function simulateCall() {
  const app = selected.value
  const agent = scopedAgents.value.find((a) => a.id === callingAgent.value)
  if (!app) return
  let error = ''
  if (!agent || agent.status !== 'active' || !agent.apps.includes(app.id))
    error = 'Agent 未获得此应用访问权，或接入已撤销。'
  else if (app.status !== 'ready')
    error = app.status === 'review' ? '应用待复核，新调用已暂停。' : '应用草稿尚不可用。'
  else if (app.check !== 'passed') error = app.error || '连接尚未检测通过。'
  output.value = error
    ? `拒绝：${error}`
    : `模拟执行完成 · exit_code: 0\nLinux demo-host 6.x\n命令：${command.value}\n（演示输出，未执行任何命令）`
  record(
    app.name,
    `${agent?.name ?? '未选 Agent'} · 命令调用`,
    error ? `拒绝：${error}` : '模拟成功 · exit_code 0',
  )
}
function closeDialogs() {
  editorOpen.value =
    detailOpen.value =
    agentOpen.value =
    credentialEditorOpen.value =
    credentialDetailOpen.value =
    confirmationOpen.value =
      false
  revealed.value = false
  inlineMaterial.value = credentialMaterial.value = ''
  output.value = ''
  confirmationAction = undefined
}
watch(workspace, () => {
  if (checkTimer !== undefined) window.clearTimeout(checkTimer)
  checkTimer = undefined
  checkingApp = undefined
  applications.value.forEach((a) => {
    if (a.check === 'checking') a.check = 'never'
  })
  closeDialogs()
  query.value = ''
  notice.value = ''
  selectedId.value = ''
  credentialId.value = ''
  agentId.value = ''
})
watch(editorOpen, (value) => {
  if (!value) inlineMaterial.value = ''
})
watch(credentialEditorOpen, (value) => {
  if (!value) credentialMaterial.value = ''
})
watch(credentialDetailOpen, (value) => {
  if (!value) revealed.value = false
})
function reset() {
  if (checkTimer !== undefined) window.clearTimeout(checkTimer)
  checkTimer = undefined
  checkingApp = undefined
  const initial = examples()
  applications.value = initial.applications
  credentials.value = initial.credentials
  agents.value = initial.agents
  closeDialogs()
  events.value = []
  query.value = ''
  scenario.value = 'success'
  notice.value = '演示已重置。'
}
onBeforeUnmount(() => {
  if (checkTimer !== undefined) window.clearTimeout(checkTimer)
})
const prototypeState = computed(() =>
  JSON.stringify(
    {
      variant: variant.value,
      workspace: workspace.value,
      section: section.value,
      applications: scopedApps.value,
      credentials: scopedCreds.value,
      agents: scopedAgents.value,
      events: scopedEvents.value,
    },
    null,
    2,
  ),
)
</script>

<template>
  <div class="sc-prototype">
    <div class="sc-banner">
      <span><strong>SSH 交互原型</strong> · 检测、调用与材料均为演示，请勿输入真实凭据。</span
      ><button @click="reset">重置演示</button>
    </div>
    <div class="sc-shell">
      <aside class="sc-sidebar">
        <div class="sc-brand"><BaseIcon name="layers" :size="24" /><strong>Veilway</strong></div>
        <p class="sc-eyebrow">访问工作台</p>
        <nav aria-label="原型主导航">
          <button
            v-for="item in navigation"
            :key="item.id"
            :class="{ active: section === item.id }"
            @click="navigate(item.id)"
          >
            <BaseIcon :name="item.icon" />{{ item.label }}
          </button>
        </nav>
        <div class="sc-sidebar-bottom">
          <BaseIcon name="shield" />
          <p>Agent 获得访问权。<br />凭据留在网关。</p>
          <small>个人开发者 · 演示</small>
        </div>
      </aside>
      <main class="sc-main">
        <header class="sc-topbar">
          <div class="sc-line">
            <label class="sc-workspace"
              >当前工作区
              <select v-model="workspace" aria-label="当前工作区">
                <option value="dev">开发空间</option>
                <option value="prod">生产空间</option>
              </select></label
            ><span class="sc-top-section">/ {{ currentLabel }}</span>
          </div>
          <span class="sc-muted">本地演示</span>
        </header>
        <div class="sc-content">
          <div v-if="notice" class="sc-notice" role="status">
            <span>{{ notice }}</span
            ><button aria-label="关闭提示" @click="notice = ''">×</button>
          </div>
          <template v-if="section === 'applications'"
            ><header class="sc-page-header">
              <div>
                <p class="sc-eyebrow">APPLICATIONS</p>
                <h1>应用</h1>
                <p class="sc-muted">连接 SSH 资源，决定 Agent 可以访问哪些主机。</p>
              </div>
              <button class="sc-button primary" @click="edit()">
                <BaseIcon name="plus" :size="16" />新建 SSH 应用
              </button>
            </header>
            <div class="sc-toolbar">
              <input
                v-model="query"
                type="search"
                aria-label="搜索应用"
                placeholder="搜索名称、地址或账号"
              /><span class="sc-muted">{{ filteredApps.length }} 个应用</span>
            </div>
            <div v-if="!filteredApps.length" class="sc-empty">
              没有匹配的应用。<button class="sc-button" @click="edit()">创建应用</button>
            </div>
            <SshCardsPrototype
              v-else-if="variant === 'A'"
              :applications="filteredApps"
              :credential-name="credentialName"
              @select="inspect"
            />
            <SshTablePrototype
              v-else-if="variant === 'B'"
              :applications="filteredApps"
              :credential-name="credentialName"
              @select="inspect"
            />
            <SshFocusPrototype
              v-else
              :applications="filteredApps"
              :credential-name="credentialName"
              @select="inspect"
            />
          </template>
          <template v-else-if="section === 'credentials'"
            ><header class="sc-page-header">
              <div>
                <p class="sc-eyebrow">CREDENTIALS</p>
                <h1>凭证</h1>
                <p class="sc-muted">统一保存、复用和轮换当前工作区的登录材料。</p>
              </div>
              <button class="sc-button primary" @click="openCredential()">＋ 新建凭证</button>
            </header>
            <div class="sc-table-wrap">
              <table class="sc-table">
                <thead>
                  <tr>
                    <th>凭证名称</th>
                    <th>类型</th>
                    <th>关联应用</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="cred in scopedCreds" :key="cred.id">
                    <td>
                      <button class="sc-link" @click="inspectCredential(cred.id)">
                        {{ cred.name }}</button
                      ><small>材料版本 {{ cred.revision }} · ••••••••</small>
                    </td>
                    <td>{{ kindLabels[cred.kind] }}</td>
                    <td>
                      <button
                        v-for="app in references(cred.id)"
                        :key="app.id"
                        class="sc-chip"
                        @click="goToApplication(app.id)"
                      >
                        {{ app.name }} ↗</button
                      ><span v-if="!references(cred.id).length" class="sc-muted">暂无关联</span>
                    </td>
                    <td>
                      <button class="sc-button" @click="openCredential(cred)">编辑 / 轮换</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
          <template v-else-if="section === 'agents'"
            ><header class="sc-page-header">
              <div>
                <p class="sc-eyebrow">AGENT CONNECTIONS</p>
                <h1>Agent 接入</h1>
                <p class="sc-muted">一次配置，使用已授权应用。日常访问持续有效直到撤销。</p>
              </div>
              <button class="sc-button primary" @click="openAgent()">＋ 连接 Agent</button>
            </header>
            <div class="sc-stack">
              <article v-for="agent in scopedAgents" :key="agent.id" class="sc-agent-row">
                <div>
                  <h2>{{ agent.name }}</h2>
                  <p class="sc-muted">
                    {{
                      agent.status === 'active'
                        ? '已接入'
                        : agent.status === 'pending'
                          ? '等待首次接入'
                          : '已撤销'
                    }}
                    · {{ agent.expires ? `到期 ${agent.expires}` : '直到主动撤销' }}
                  </p>
                  <div class="sc-line sc-wrap">
                    <span v-for="id in agent.apps" :key="id" class="sc-chip">{{
                      applications.find((a) => a.id === id)?.name
                    }}</span
                    ><span v-if="!agent.apps.length" class="sc-muted">暂无可用应用</span>
                  </div>
                </div>
                <div class="sc-actions">
                  <button
                    class="sc-button"
                    :disabled="agent.status === 'revoked'"
                    @click="openAgent(agent)"
                  >
                    {{ agent.status === 'pending' ? '继续接入' : '管理可用应用' }}</button
                  ><button
                    class="sc-button danger"
                    :disabled="agent.status === 'revoked'"
                    @click="revoke(agent)"
                  >
                    撤销访问
                  </button>
                </div>
              </article>
            </div>
          </template>
          <template v-else-if="section === 'activity'"
            ><header class="sc-page-header">
              <div>
                <p class="sc-eyebrow">ACTIVITY</p>
                <h1>访问记录</h1>
                <p class="sc-muted">连接检测、授权变更与命令调用，按当前工作区查看。</p>
              </div>
            </header>
            <p v-if="!scopedEvents.length" class="sc-empty">
              体验一次检测或调用，记录会出现在这里。
            </p>
            <ol v-else class="sc-event-list">
              <li v-for="event in scopedEvents" :key="event.id">
                <time>{{ event.time }}</time>
                <div>
                  <strong>{{ event.subject }} · {{ event.action }}</strong>
                  <p class="sc-muted">{{ event.result }}</p>
                </div>
              </li>
            </ol></template
          >
          <template v-else
            ><header class="sc-page-header">
              <div>
                <p class="sc-eyebrow">SETTINGS</p>
                <h1>设置</h1>
                <p class="sc-muted">工作区与高级管理，按需展开。</p>
              </div>
            </header>
            <section class="sc-panel">
              <h2>工作区</h2>
              <p class="sc-muted">开发空间、生产空间。日常操作在顶部切换管理范围。</p>
            </section>
            <details class="sc-panel">
              <summary>高级管理</summary>
              <p class="sc-muted">
                插件、代理、身份诊断与底层授权管理在这里按需进入。原型不提供真实配置操作。
              </p>
            </details></template
          >
          <details class="sc-state">
            <summary>原型实验台 · 场景与完整状态</summary>
            <label class="sc-field"
              >下一次模拟检测结果<select v-model="scenario" aria-label="模拟检测结果">
                <option value="success">检测成功</option>
                <option value="network">地址不可达</option>
                <option value="auth">认证失败</option>
                <option value="host_changed">已知主机指纹变化</option>
              </select></label
            >
            <pre>{{ prototypeState }}</pre>
          </details>
        </div>
      </main>
    </div>
    <PrototypeSwitcher :variant="variant" :label="variantLabels[variant]" @step="stepVariant" />

    <BaseModal v-model="editorOpen" :title="draft.id ? '编辑 SSH 应用' : '新建 SSH 应用'" size="2xl"
      ><form id="sc-app-form" class="sc-form" @submit.prevent="saveAndCheck">
        <p class="sc-muted">
          {{ workspace === 'dev' ? '开发空间' : '生产空间' }} · 主机身份首次自动记录，后续严格校验。
        </p>
        <label class="sc-field"
          >应用名称<input v-model="draft.name" required placeholder="例如：开发服务器"
        /></label>
        <div class="sc-fields">
          <label class="sc-field"
            >主机地址<input v-model="draft.host" required placeholder="例如：dev.internal" /></label
          ><label class="sc-field">登录账号<input v-model="draft.user" required /></label>
        </div>
        <fieldset class="sc-credential-choice">
          <legend>登录凭证</legend>
          <div class="sc-actions">
            <button
              type="button"
              :class="['sc-button', { primary: credentialMode === 'existing' }]"
              @click="credentialMode = 'existing'"
            >
              选择已有</button
            ><button
              type="button"
              :class="['sc-button', { primary: credentialMode === 'new' }]"
              @click="credentialMode = 'new'"
            >
              新建凭证
            </button>
          </div>
          <label v-if="credentialMode === 'existing'" class="sc-field"
            >当前工作区凭证<select v-model="draft.credential" required>
              <option value="" disabled>请选择</option>
              <option v-for="cred in sshCreds" :key="cred.id" :value="cred.id">
                {{ cred.name }} · {{ kindLabels[cred.kind] }}
              </option>
            </select></label
          ><template v-else
            ><label class="sc-field"
              >凭证名称<input
                v-model="inlineName"
                :placeholder="`${draft.name || '应用名称'}登录凭证`" /></label
            ><label class="sc-field"
              >类型<select v-model="inlineKind">
                <option value="keypair">SSH 私钥</option>
                <option value="password">密码</option>
              </select></label
            ><label class="sc-field"
              >{{ inlineKind === 'keypair' ? '私钥（演示材料）' : '密码（演示材料）'
              }}<textarea v-model="inlineMaterial" required rows="2" placeholder="仅填写演示值" />
            </label>
            <p class="sc-muted">随应用保存，之后可以在凭证库中复用和轮换。</p></template
          >
        </fieldset>
        <details class="sc-advanced">
          <summary>高级设置</summary>
          <label class="sc-field"
            >端口<input
              v-model.number="draft.port"
              type="number"
              min="1"
              max="65535"
              required /></label
          ><label class="sc-field"
            >预先指定已知主机指纹（可选）<input
              v-model="draft.fingerprint"
              placeholder="不填写时首次自动记录"
          /></label>
          <p class="sc-muted">命令使用所选远端账号的实际权限。原型仅模拟直连 SSH。</p>
        </details>
        <p v-if="notice" role="status" class="sc-warning">{{ notice }}</p>
      </form>
      <template #footer
        ><button class="sc-button" @click="editorOpen = false">取消</button
        ><button class="sc-button primary" type="submit" form="sc-app-form">
          保存并检测
        </button></template
      ></BaseModal
    >

    <BaseModal v-model="detailOpen" :title="selected?.name ?? '应用详情'" size="2xl"
      ><div v-if="selected" class="sc-form">
        <div class="sc-line">
          <span :class="['sc-status', selected.status]">{{ statusLabels[selected.status] }}</span
          ><span class="sc-muted">{{
            selected.check === 'checking'
              ? '检测中…'
              : selected.check === 'passed'
                ? '检测通过'
                : selected.check === 'failed'
                  ? '检测失败'
                  : '待检测'
          }}</span>
        </div>
        <p class="sc-address">{{ selected.user }}@{{ selected.host }}:{{ selected.port }}</p>
        <dl class="sc-facts">
          <div>
            <dt>登录凭证</dt>
            <dd>
              <button class="sc-link" @click="goToCredential(selected.credential)">
                {{ credentialName(selected.credential) }} ↗
              </button>
            </dd>
          </div>
          <div>
            <dt>允许操作</dt>
            <dd>执行命令 · 受远端账号权限约束</dd>
          </div>
          <div>
            <dt>已获授权 Agent</dt>
            <dd>
              {{
                authorizedAgents(selected.id)
                  .map((a) => a.name)
                  .join('、') || '尚未授权'
              }}
            </dd>
          </div>
        </dl>
        <p v-if="selected.error" class="sc-warning" role="alert">{{ selected.error }}</p>
        <p v-if="selected.status === 'review'" class="sc-warning">
          新的 Agent 调用已暂停。检测通过后，需要确认恢复原有访问。
        </p>
        <div class="sc-actions sc-wrap">
          <button
            v-if="selected.status === 'ready'"
            class="sc-button primary"
            :disabled="selected.check !== 'passed'"
            @click="openAgent(undefined, selected.id)"
          >
            授权给 Agent</button
          ><button
            v-if="selected.status === 'review'"
            class="sc-button primary"
            :disabled="selected.check !== 'passed'"
            @click="restore(selected)"
          >
            确认恢复访问</button
          ><button class="sc-button" @click="edit(selected)">编辑应用</button
          ><button
            class="sc-button"
            :disabled="selected.check === 'checking'"
            @click="check(selected)"
          >
            {{ selected.check === 'checking' ? '检测中…' : '重新检测' }}
          </button>
        </div>
        <details class="sc-advanced">
          <summary>主机信任与维护</summary>
          <p class="sc-muted">{{ selected.fingerprint || '尚未记录主机身份' }}</p>
          <div class="sc-actions">
            <button class="sc-button" @click="updateTrust(selected)">更新主机信任</button
            ><button class="sc-button danger" @click="deleteApp(selected)">删除应用</button>
          </div>
        </details>
        <section class="sc-call">
          <h3>体验 Agent 调用</h3>
          <p class="sc-muted">实验台仅模拟授权检查和结果，不会执行命令。</p>
          <label class="sc-field"
            >调用 Agent<select v-model="callingAgent">
              <option value="">未选择</option>
              <option v-for="agent in scopedAgents" :key="agent.id" :value="agent.id">
                {{ agent.name }}{{ agent.status === 'revoked' ? ' · 已撤销' : '' }}
              </option>
            </select></label
          ><label class="sc-field">示例命令<input v-model="command" /></label
          ><button class="sc-button" @click="simulateCall">模拟调用</button>
          <pre v-if="output" class="sc-output" role="status">{{ output }}</pre>
        </section>
      </div></BaseModal
    >

    <BaseModal
      v-model="credentialEditorOpen"
      :title="credentialDraft.id ? '编辑 / 轮换凭证' : '新建凭证'"
      ><form id="sc-cred-form" class="sc-form" @submit.prevent="saveCredential">
        <label class="sc-field">名称<input v-model="credentialDraft.name" required /></label
        ><label class="sc-field"
          >类型<select v-model="credentialDraft.kind" :disabled="!!credentialDraft.id">
            <option v-for="(label, kind) in kindLabels" :key="kind" :value="kind">
              {{ label }}
            </option>
          </select></label
        ><label class="sc-field"
          >{{ credentialDraft.id ? '新的演示材料' : '演示材料'
          }}<textarea v-model="credentialMaterial" required rows="3" />
        </label>
        <p class="sc-muted">
          关联应用保留引用，轮换后使用新材料。本原型只保存名称、类型与材料版本。
        </p>
        <p v-if="notice" role="status" class="sc-warning">{{ notice }}</p>
      </form>
      <template #footer
        ><button class="sc-button" @click="credentialEditorOpen = false">取消</button
        ><button class="sc-button primary" type="submit" form="sc-cred-form">
          保存凭证
        </button></template
      ></BaseModal
    >

    <BaseModal v-model="credentialDetailOpen" :title="selectedCredential?.name ?? '凭证详情'"
      ><div v-if="selectedCredential" class="sc-form">
        <p class="sc-muted">
          {{ kindLabels[selectedCredential.kind] }} · 材料版本 {{ selectedCredential.revision }}
        </p>
        <p class="sc-secret">
          {{
            revealed
              ? `DEMO-${selectedCredential.kind}-version-${selectedCredential.revision}`
              : '••••••••••••••••'
          }}
        </p>
        <div class="sc-actions">
          <button v-if="!revealed" class="sc-button" @click="revealCredential">查看明文</button
          ><button
            v-else
            class="sc-button"
            @click="
              copyText(`DEMO-${selectedCredential.kind}-version-${selectedCredential.revision}`)
            "
          >
            复制演示材料</button
          ><button class="sc-button" @click="editCurrentCredential">编辑 / 轮换</button>
        </div>
        <h3>关联应用</h3>
        <button
          v-for="app in references(selectedCredential.id)"
          :key="app.id"
          class="sc-reference"
          @click="goToApplication(app.id)"
        >
          {{ app.name }} <span>查看应用 ↗</span>
        </button>
        <p v-if="!references(selectedCredential.id).length" class="sc-muted">暂无关联应用。</p>
        <p v-else class="sc-muted">正在使用的凭证不能删除，先在关联应用中更换凭证。</p>
        <button class="sc-button danger" @click="deleteCredential(selectedCredential)">
          删除凭证
        </button>
      </div></BaseModal
    >

    <BaseModal
      v-model="agentOpen"
      :title="currentAgent ? '管理 Agent 访问' : '连接 Agent'"
      size="2xl"
      ><div class="sc-form">
        <template v-if="!configVisible"
          ><label class="sc-field"
            >授权对象<select v-model="agentId" @change="chooseAgent">
              <option value="">连接新 Agent</option>
              <option
                v-for="agent in scopedAgents.filter((a) => a.status === 'active')"
                :key="agent.id"
                :value="agent.id"
              >
                {{ agent.name }}（已接入）
              </option>
            </select></label
          ><label v-if="!currentAgent" class="sc-field"
            >Agent 名称<input v-model="agentName" placeholder="例如：我的开发 Agent"
          /></label>
          <fieldset class="sc-grants">
            <legend>允许使用的应用</legend>
            <label v-for="app in scopedApps" :key="app.id"
              ><input
                v-model="grantApps"
                type="checkbox"
                :value="app.id"
                :disabled="
                  (app.status !== 'ready' || app.check !== 'passed') &&
                  !currentAgent?.apps.includes(app.id)
                "
              /><span
                ><strong>{{ app.name }}</strong
                ><small
                  >{{ app.user }}@{{ app.host }} ·
                  {{ app.status === 'ready' ? '执行命令' : statusLabels[app.status] }}</small
                ></span
              ></label
            >
          </fieldset>
          <p class="sc-muted">
            {{
              currentAgent
                ? '调整可用应用即可，无需重新安装或复制配置。'
                : '默认持续有效，直到你主动撤销。'
            }}
          </p>
          <details v-if="!currentAgent" class="sc-advanced">
            <summary>临时访问期限</summary>
            <label class="sc-field"
              >到期时间<select v-model="expiryDays">
                <option value="">直到主动撤销</option>
                <option value="1">1 天后</option>
                <option value="7">7 天后</option>
                <option value="30">30 天后</option>
              </select></label
            >
          </details>
          <button
            class="sc-button primary"
            :disabled="!agentName.trim() || !grantApps.length"
            @click="saveAgent"
          >
            {{ currentAgent ? '保存可用应用' : '授权并生成配置' }}
          </button></template
        ><template v-else
          ><h3>已授权，等待首次接入</h3>
          <p class="sc-muted">安装码十分钟有效。首次接入后复用同一配置，短期运行会话自动续期。</p>
          <pre class="sc-output">{{ configText }}</pre>
          <button class="sc-button primary" @click="copyText(configText)">复制演示配置</button>
          <section class="sc-call">
            <p class="sc-muted">原型实验台：模拟客户端安装后的状态变化。</p>
            <button class="sc-button" @click="simulateInstall">模拟完成首次接入</button>
          </section></template
        >
      </div></BaseModal
    >

    <BaseModal v-model="confirmationOpen" :title="confirmationTitle" size="md"
      ><p>{{ confirmationMessage }}</p>
      <template #footer
        ><button class="sc-button" @click="confirmationOpen = false">取消</button
        ><button class="sc-button primary" @click="acceptConfirmation">确认</button></template
      ></BaseModal
    >
  </div>
</template>
