<!--
THROWAWAY PROTOTYPE: Which application layout makes connection and permissions easiest to understand?
Selected design: A — application overview. Comparison source is archived in docs/design-archives.
There is no existing application route; this dev-only surface uses the existing Vue router and UI tokens.
All applications, checks, permissions and calls are simulated in memory. No API or credential storage.
-->
<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import BaseModal from '../../../components/base/BaseModal.vue'
import BaseIcon from '../../../components/base/BaseIcon.vue'
import ApplicationOverview from './ApplicationOverview.vue'
import {
  applicationTypes,
  blankApplication,
  connectionLabel,
  exampleApplications,
  operationOptions,
  permissions,
  type ApplicationKind,
  type PrototypeApplication,
} from './model'
import './prototype.css'

const applications = ref(exampleApplications())
const query = ref('')
const section = ref('applications')
const selectedId = ref('demo-ssh')
const selected = computed(() => applications.value.find((app) => app.id === selectedId.value))
const filtered = computed(() =>
  applications.value.filter((app) =>
    `${app.name} ${app.host} ${app.kind}`.toLowerCase().includes(query.value.trim().toLowerCase()),
  ),
)
const editorOpen = ref(false)
const detailOpen = ref(false)
const connectOpen = ref(false)
const draft = ref(blankApplication())
const notice = ref('')
const checkResult = ref<'idle' | 'checking' | 'connected' | 'failed'>('idle')
const checkScenario = ref('success')
const callOperation = ref('execute')
const callInput = ref('uname -a')
const callOutput = ref('')
const copied = ref(false)
const events = ref<{ id: number; application: string; action: string; result: string }[]>([])
let sequence = 3
let checkTimer: number | undefined
const copy = (app: PrototypeApplication) => ({ ...app, operations: [...app.operations] })
const connectionSettings = (app: PrototypeApplication) =>
  JSON.stringify([
    app.kind,
    app.host.trim(),
    app.port,
    app.user.trim(),
    app.authentication,
    app.credential,
    app.database,
    app.tls,
    app.jump,
  ])
function record(application: string, action: string, result: string) {
  events.value.unshift({ id: events.value.length + 1, application, action, result })
}
function cancelCheck() {
  if (checkTimer !== undefined) window.clearTimeout(checkTimer)
  checkTimer = undefined
}
function openCreate(kind: ApplicationKind = 'ssh') {
  cancelCheck()
  draft.value = blankApplication(kind)
  checkResult.value = 'idle'
  editorOpen.value = true
}
function changeKind(kind: ApplicationKind) {
  draft.value = { ...blankApplication(kind), name: draft.value.name }
}
function edit(id: string) {
  const app = applications.value.find((item) => item.id === id)
  if (!app) return
  detailOpen.value = false
  draft.value = copy(app)
  checkResult.value = 'idle'
  editorOpen.value = true
}
watch(
  () => connectionSettings(draft.value),
  () => {
    cancelCheck()
    checkResult.value = 'idle'
  },
)
watch(editorOpen, (value) => {
  if (!value) cancelCheck()
})
const canCheck = computed(() =>
  Boolean(
    draft.value.host.trim() &&
    draft.value.user.trim() &&
    draft.value.port >= 1 &&
    draft.value.port <= 65535,
  ),
)
function checkDraft() {
  if (!canCheck.value) return
  cancelCheck()
  checkResult.value = 'checking'
  checkTimer = window.setTimeout(() => {
    checkResult.value = checkScenario.value === 'success' ? 'connected' : 'failed'
    checkTimer = undefined
  }, 500)
}
function save() {
  const app = copy(draft.value)
  app.name = app.name.trim()
  app.host = app.host.trim()
  app.user = app.user.trim()
  const previous = applications.value.find((item) => item.id === app.id)
  app.connection =
    checkResult.value === 'connected'
      ? 'connected'
      : checkResult.value === 'failed'
        ? 'failed'
        : previous && connectionSettings(previous) === connectionSettings(app)
          ? previous.connection
          : 'unchecked'
  if (!app.id) {
    app.id = `demo-app-${++sequence}`
    applications.value.push(app)
  } else {
    applications.value = applications.value.map((item) => (item.id === app.id ? app : item))
  }
  selectedId.value = app.id
  record(app.name, '保存应用配置', '演示：已保存到内存')
  editorOpen.value = false
  query.value = ''
  notice.value = `已保存「${app.name}」的演示配置。刷新页面会重置。`
  inspect(app.id)
}
function inspect(id: string) {
  selectedId.value = id
  const app = applications.value.find((item) => item.id === id)
  if (!app) return
  callOperation.value = operationOptions[app.kind][0].value
  callInput.value =
    app.kind === 'ssh'
      ? 'uname -a'
      : app.kind === 'mysql'
        ? 'SELECT * FROM orders LIMIT 10'
        : 'preview:build-status'
  callOutput.value = ''
  detailOpen.value = true
}
function connect(id: string) {
  selectedId.value = id
  detailOpen.value = false
  copied.value = false
  connectOpen.value = true
}
function toggleEnabled() {
  if (!selected.value) return
  selected.value.enabled = !selected.value.enabled
  record(selected.value.name, selected.value.enabled ? '启用应用' : '停用应用', '演示：配置已更新')
  notice.value = `${selected.value.name} 已${selected.value.enabled ? '启用' : '停用'}（演示）。`
}
function checkSelected() {
  if (!selected.value) return
  selected.value.connection = checkScenario.value === 'success' ? 'connected' : 'failed'
  record(
    selected.value.name,
    '测试连接',
    checkScenario.value === 'success' ? '演示：检测通过' : '演示：连接失败',
  )
}
const agentPrompt = computed(() =>
  selected.value
    ? `通过 Veilway 接入应用「${selected.value.name}」，按应用中配置的权限完成一次访问测试。\n应用标识：${selected.value.id}\n（此处为交互原型演示，尚未提供实际接入命令。）`
    : '',
)
async function copyPrompt() {
  try {
    await navigator.clipboard.writeText(agentPrompt.value)
    copied.value = true
  } catch {
    notice.value = '未能访问剪贴板，可手动选择并复制接入说明。'
  }
}
function finishConnect() {
  if (!selected.value?.enabled) return
  selected.value.agentConnected = true
  record(selected.value.name, 'Agent 接入', '演示：接入完成')
  notice.value = `${selected.value.name} 的 Agent 接入演示已完成。`
  connectOpen.value = false
}
function simulateCall() {
  if (!selected.value) return
  const allowed = selected.value.enabled && selected.value.operations.includes(callOperation.value)
  callOutput.value = allowed
    ? `演示：当前应用已允许「${operationOptions[selected.value.kind].find((item) => item.value === callOperation.value)?.title}」。\n输入已记录，未发送到服务器、未执行：\n${callInput.value}`
    : `演示：请求被拒绝。${!selected.value.enabled ? '应用已停用。' : '创建应用时未允许这项操作，请由用户修改应用权限。'}`
  record(
    selected.value.name,
    `调用：${callOperation.value}`,
    allowed ? '演示：权限允许，未实际执行' : '演示：权限拒绝',
  )
}
function reset() {
  cancelCheck()
  applications.value = exampleApplications()
  selectedId.value = 'demo-ssh'
  section.value = 'applications'
  checkScenario.value = 'success'
  checkResult.value = 'idle'
  draft.value = blankApplication()
  callOutput.value = ''
  copied.value = false
  sequence = 3
  events.value = []
  query.value = ''
  editorOpen.value = detailOpen.value = connectOpen.value = false
  notice.value = '演示状态已重置。'
}
const prototypeState = computed(() =>
  JSON.stringify(
    {
      layout: 'application-overview',
      selectedId: selectedId.value,
      scenario: checkScenario.value,
      applications: applications.value,
      draft: editorOpen.value ? draft.value : null,
      checkResult: checkResult.value,
      events: events.value,
    },
    null,
    2,
  ),
)
onBeforeUnmount(cancelCheck)
</script>

<template>
  <div class="app-prototype">
    <div class="p-demo-banner">
      <span
        ><strong>交互原型</strong> ·
        全部为演示数据；检测与调用不会连接真实资源，请勿输入真实凭据。</span
      ><button @click="reset">重置演示</button>
    </div>
    <div class="p-shell">
      <aside class="p-sidebar">
        <div class="p-brand">
          <span class="brand-mark"><BaseIcon name="layers" :size="21" /></span
          ><strong>Veilway</strong>
        </div>
        <div class="p-space">
          <span class="p-space-avatar">个</span>
          <div><strong>个人空间</strong><small>开发者工作台 · 演示</small></div>
        </div>
        <nav aria-label="原型导航">
          <button :class="{ active: section === 'applications' }" @click="section = 'applications'">
            <BaseIcon name="grid" />应用</button
          ><button :class="{ active: section === 'activity' }" @click="section = 'activity'">
            <BaseIcon name="activity" />访问记录<span v-if="events.length" class="p-nav-count">{{
              events.length
            }}</span>
          </button>
        </nav>
        <div class="p-sidebar-note">
          <BaseIcon name="shield" /><strong>连接资源，保留控制。</strong>
          <p>权限在创建应用时设置，Agent 按配置使用。</p>
        </div>
      </aside>
      <main class="p-main">
        <div class="p-topline">
          <span
            >个人空间 <span aria-hidden="true">/</span>
            {{ section === 'applications' ? '应用' : '访问记录' }}</span
          ><span class="p-demo-dot">本地演示</span>
        </div>
        <div v-if="notice" class="p-notice" role="status">
          <span>{{ notice }}</span
          ><button aria-label="关闭提示" @click="notice = ''">×</button>
        </div>
        <div class="p-content">
          <template v-if="section === 'applications'">
            <ApplicationOverview
              :applications="filtered"
              :query="query"
              @create="openCreate"
              @select="inspect"
              @query="query = $event"
            />
          </template>
          <section v-else>
            <header class="p-page-header">
              <div>
                <p class="p-eyebrow">ACTIVITY</p>
                <h1>访问记录</h1>
                <p class="p-muted">本次原型操作的演示记录，刷新即清空。</p>
              </div>
            </header>
            <div v-if="!events.length" class="p-empty">
              <h2>还没有操作记录</h2>
              <p>创建应用、修改权限或体验一次调用后，会显示在这里。</p>
              <button class="p-button" @click="section = 'applications'">返回应用</button>
            </div>
            <ol v-else class="p-event-list">
              <li v-for="event in events" :key="event.id">
                <span class="p-event-number">{{ event.id.toString().padStart(2, '0') }}</span>
                <div>
                  <strong>{{ event.application }} · {{ event.action }}</strong>
                  <p>{{ event.result }}</p>
                </div>
              </li>
            </ol>
          </section>
          <details class="p-state">
            <summary>查看原型状态</summary>
            <label
              >模拟连接结果<select v-model="checkScenario" aria-label="模拟连接结果">
                <option value="success">成功</option>
                <option value="failure">失败</option>
              </select></label
            >
            <pre>{{ prototypeState }}</pre>
          </details>
        </div>
      </main>
    </div>

    <BaseModal
      v-model="editorOpen"
      :title="draft.id ? '编辑应用' : '创建应用'"
      description="连接和权限在这里一次配好。此表单仅用于交互演示。"
    >
      <form id="prototype-application-form" class="prototype-editor" @submit.prevent="save">
        <fieldset v-if="!draft.id" class="p-form-types">
          <legend class="p-field-label">应用类型</legend>
          <label
            v-for="(type, key) in applicationTypes"
            :key="key"
            :class="{ selected: draft.kind === key }"
            ><input
              type="radio"
              name="application-kind"
              :value="key"
              :checked="draft.kind === key"
              @change="changeKind(key)"
            /><span>{{ type.title }}</span></label
          >
        </fieldset>
        <label class="p-field"
          >应用名称<input
            v-model="draft.name"
            required
            maxlength="80"
            placeholder="例如：开发服务器"
        /></label>
        <section class="p-form-section">
          <h3><span>01</span>连接信息</h3>
          <div class="p-form-row host">
            <label class="p-field"
              >主机地址<input
                v-model="draft.host"
                required
                placeholder="例如：dev.internal" /></label
            ><label class="p-field"
              >端口<input v-model.number="draft.port" type="number" min="1" max="65535" required
            /></label>
          </div>
          <div class="p-form-row">
            <label class="p-field"
              >{{ draft.kind === 'redis' ? 'ACL 账号' : '连接账号'
              }}<input v-model="draft.user" required placeholder="例如：developer" /></label
            ><label v-if="draft.kind === 'ssh'" class="p-field"
              >认证方式<select v-model="draft.authentication">
                <option value="private_key">SSH 私钥</option>
                <option value="password">密码</option>
                <option value="certificate">SSH 证书</option>
              </select></label
            ><label v-else class="p-field"
              >{{ draft.kind === 'redis' ? '数据库编号' : '数据库名称'
              }}<input
                v-model="draft.database"
                required
                :placeholder="draft.kind === 'mysql' ? 'orders' : '0'"
            /></label>
          </div>
          <label class="p-field"
            >认证凭据<select v-model="draft.credential">
              <option value="demo-credential">演示凭据（无真实密码或私钥）</option>
              <option value="demo-alternative">另一份演示凭据</option>
            </select></label
          >
        </section>
        <section class="p-form-section">
          <h3><span>02</span>访问权限</h3>
          <label v-if="draft.kind !== 'ssh'" class="p-field"
            >{{ draft.kind === 'mysql' ? '允许访问的表或视图' : '允许访问的键范围'
            }}<input
              v-model="draft.scope"
              required
              :placeholder="
                draft.kind === 'mysql' ? '例如：orders, order_items' : '例如：preview:*'
              " /></label
          ><label
            v-for="operation in operationOptions[draft.kind]"
            :key="operation.value"
            class="p-permission-option"
            ><input v-model="draft.operations" type="checkbox" :value="operation.value" /><span
              ><strong>{{ operation.title }}</strong
              ><small>{{ operation.hint }}</small></span
            ></label
          >
          <p class="p-form-hint">
            {{
              draft.kind === 'ssh'
                ? '命令使用远端账号已有的文件、网络及系统权限。'
                : '权限设置不会提升上游账号本身的权限。'
            }}
          </p>
          <label class="p-permission-option compact"
            ><input v-model="draft.enabled" type="checkbox" /><span
              ><strong>启用此应用</strong><small>停用时拒绝新的调用。</small></span
            ></label
          >
        </section>
        <details class="p-advanced">
          <summary>高级连接设置</summary>
          <div class="p-form-row">
            <label class="p-field"
              >执行时限（秒）<input
                v-model.number="draft.timeout"
                type="number"
                min="1"
                max="300"
                required /></label
            ><label class="p-field"
              >SSH 跳板<input v-model="draft.jump" placeholder="无，使用直连"
            /></label>
          </div>
          <label v-if="draft.kind !== 'ssh'" class="p-permission-option compact"
            ><input v-model="draft.tls" type="checkbox" /><span>使用 TLS</span></label
          >
          <p v-else class="p-form-hint">正式接入会验证 SSH 主机身份；本原型不执行指纹探测。</p>
        </details>
        <div class="p-check-area">
          <button
            type="button"
            class="p-button"
            :disabled="!canCheck || checkResult === 'checking'"
            @click="checkDraft"
          >
            {{ checkResult === 'checking' ? '模拟检测中…' : '测试连接（演示）' }}
          </button>
          <p v-if="checkResult === 'connected'" role="status" class="p-result success">
            演示：连接检测通过。尚未访问真实服务。
          </p>
          <p v-else-if="checkResult === 'failed'" role="alert" class="p-result failure">
            演示：连接失败。可调整配置，或保留为待处理应用。
          </p>
          <p v-else class="p-form-hint">可先保存配置；连接状态与操作权限分别显示。</p>
        </div>
      </form>
      <template #footer
        ><button class="p-button" @click="editorOpen = false">取消</button
        ><button
          class="p-button primary"
          form="prototype-application-form"
          type="submit"
          :disabled="checkResult === 'checking'"
        >
          保存应用
        </button></template
      >
    </BaseModal>

    <BaseModal
      v-model="detailOpen"
      :title="selected?.name ?? '应用详情'"
      description="应用配置、连接状态和调用行为均为演示。"
    >
      <div v-if="selected" class="prototype-editor">
        <div class="p-row">
          <span class="p-badge" :class="selected.enabled ? 'positive' : ''">{{
            selected.enabled ? '已启用' : '已停用'
          }}</span
          ><span :class="['p-connection', selected.connection]">{{
            connectionLabel(selected)
          }}</span>
        </div>
        <p class="p-endpoint p-detail-endpoint">
          {{ selected.user }}@{{ selected.host }}:{{ selected.port }}
        </p>
        <dl class="p-compact-facts">
          <div>
            <dt>类型</dt>
            <dd>{{ applicationTypes[selected.kind].title }}</dd>
          </div>
          <div>
            <dt>允许操作</dt>
            <dd>{{ permissions(selected) }}</dd>
          </div>
          <div v-if="selected.kind !== 'ssh'">
            <dt>访问范围</dt>
            <dd>{{ selected.database }} / {{ selected.scope }}</dd>
          </div>
          <div>
            <dt>Agent</dt>
            <dd>{{ selected.agentConnected ? '已接入（演示）' : '等待接入' }}</dd>
          </div>
        </dl>
        <div class="p-action-row">
          <button
            class="p-button primary"
            :disabled="!selected.enabled"
            @click="connect(selected.id)"
          >
            接入 Agent</button
          ><button class="p-button" @click="edit(selected.id)">编辑配置</button
          ><button class="p-button" @click="checkSelected">测试连接（演示）</button
          ><button class="p-button" @click="toggleEnabled">
            {{ selected.enabled ? '停用应用' : '启用应用' }}
          </button>
        </div>
        <section class="p-form-section">
          <h3>体验权限效果</h3>
          <p class="p-form-hint">下面只演示应用设置如何影响调用，所有输入均不会执行。</p>
          <label class="p-field"
            >操作<select v-model="callOperation">
              <option
                v-for="operation in operationOptions[selected.kind]"
                :key="operation.value"
                :value="operation.value"
              >
                {{ operation.title }}
              </option>
            </select></label
          ><label class="p-field"
            >{{
              selected.kind === 'ssh'
                ? '示例命令'
                : selected.kind === 'mysql'
                  ? '示例 SQL'
                  : '示例键'
            }}<textarea v-model="callInput" rows="3" spellcheck="false" /></label
          ><button class="p-button" @click="simulateCall">模拟调用</button>
          <pre v-if="callOutput" class="p-call-output" role="status">{{ callOutput }}</pre>
        </section>
      </div>
    </BaseModal>

    <BaseModal
      v-model="connectOpen"
      title="接入 Agent"
      description="这是接入流程演示，尚未注册真实 Agent 或签发凭证。"
    >
      <div v-if="selected" class="prototype-editor">
        <div class="p-connect-summary">
          <span class="p-type-mark" :class="selected.kind">{{
            applicationTypes[selected.kind].mark
          }}</span>
          <div>
            <strong>{{ selected.name }}</strong>
            <p>{{ permissions(selected) }}</p>
          </div>
        </div>
        <ol class="p-connect-steps">
          <li>
            <span>1</span>
            <div>
              <strong>让 Agent 使用 Veilway 接入能力</strong>
              <p>识别应用并发起接入，自动准备本地身份。</p>
            </div>
          </li>
          <li>
            <span>2</span>
            <div>
              <strong>在网页确认应用访问</strong>
              <p>沿用创建时配置的权限，不重复申请已允许的写入。</p>
            </div>
          </li>
          <li>
            <span>3</span>
            <div>
              <strong>自动完成认证并验证访问</strong>
              <p>密钥与会话处理由配套客户端代码负责。</p>
            </div>
          </li>
        </ol>
        <pre class="p-prompt">{{ agentPrompt }}</pre>
        <div class="p-action-row">
          <button class="p-button" @click="copyPrompt">
            {{ copied ? '说明已复制' : '复制演示说明' }}</button
          ><button class="p-button primary" :disabled="!selected.enabled" @click="finishConnect">
            模拟完成接入
          </button>
        </div>
      </div>
    </BaseModal>
  </div>
</template>
