<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { api, type ApplicationSummary, type JumpAsset } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import SshChallengePanel from './SshChallengePanel.vue'

const props = defineProps<{
  application: Pick<ApplicationSummary, 'id' | 'name' | 'jumpserver_mode'>
  workspaceSlug: string
  asset?: JumpAsset
}>()
const emit = defineEmits<{ close: [] }>()
const view = ref<HTMLElement>()
const id = ref('')
const status = ref<'connecting' | 'ready' | 'failed' | 'closed'>('connecting')
let socket: WebSocket | undefined
let observer: ResizeObserver | undefined
let term: Terminal | undefined
let destroyed = false

function end() {
  if (destroyed) return
  destroyed = true
  observer?.disconnect()
  socket?.close()
  term?.dispose()
}
function close() {
  end()
  emit('close')
}
function fail() {
  if (destroyed) return
  status.value = 'failed'
  end()
}
function send(data: string | Uint8Array<ArrayBuffer>) {
  if (!destroyed && socket?.readyState === WebSocket.OPEN && status.value === 'ready') {
    if (socket.bufferedAmount > 1024 * 1024) {
      fail()
      return
    }
    if (typeof data === 'string') socket.send(data)
    else for (let i = 0; i < data.length; i += 65536) socket.send(data.subarray(i, i + 65536))
  }
}

async function start() {
  if (
    authState.mode !== 'local' ||
    (props.application.jumpserver_mode !== 'inventory' &&
      (props.application.jumpserver_mode !== 'menu' || props.asset))
  )
    return fail()
  try {
    const { connection_id } = await api.startSshMenu(
      props.workspaceSlug,
      props.application.id,
      props.asset?.id,
    )
    if (destroyed) return
    id.value = connection_id
    const url = new URL(
      '/api/v1/account/ssh-menu/' + encodeURIComponent(connection_id),
      window.location.origin,
    )
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(url)
    socket = ws
    ws.binaryType = 'arraybuffer'
    ws.onerror = fail
    ws.onclose = () => {
      if (destroyed) return
      status.value = status.value === 'ready' ? 'closed' : 'failed'
      end()
    }
    ws.onmessage = ({ data }) => {
      if (destroyed) return
      if (data instanceof ArrayBuffer && status.value === 'ready' && term) {
        term.write(new Uint8Array(data))
        return
      }
      if (typeof data !== 'string') return fail()
      try {
        const event = JSON.parse(data)
        if (event.status === 'connecting' && status.value === 'connecting') return
        if (event.status === 'closed') {
          status.value = 'closed'
          end()
          return
        }
        if (event.status !== 'ready' || status.value !== 'connecting' || !view.value) return fail()
        status.value = 'ready'
        // Attach input only once the authenticated PTY is ready. Never buffer pre-login keystrokes.
        const terminal = new Terminal({
          fontFamily: '"JetBrains Mono", monospace',
          fontSize: 14,
          scrollback: 1000,
          theme: { background: '#111113', foreground: '#fafafa' },
          linkHandler: { activate: () => {} },
        })
        term = terminal
        const fit = new FitAddon()
        terminal.loadAddon(fit)
        terminal.open(view.value)
        const encoder = new TextEncoder()
        terminal.onData((text) => send(encoder.encode(text)))
        terminal.onBinary((bytes) => send(Uint8Array.from(bytes, (c) => c.charCodeAt(0))))
        terminal.onResize(({ cols, rows }) => send(JSON.stringify({ cols, rows })))
        observer = new ResizeObserver(() => fit.fit())
        observer.observe(view.value)
        void nextTick(() => {
          if (destroyed) return
          fit.fit()
          send(JSON.stringify({ cols: terminal.cols, rows: terminal.rows }))
          terminal.focus()
        })
      } catch {
        fail()
      }
    }
  } catch {
    fail()
  }
}
onMounted(start)
watch(() => authState.user?.subject, close)
onBeforeUnmount(end)
</script>
<template>
  <BaseModal
    :model-value="true"
    :title="asset ? application.name + ' · ' + asset.name : application.name"
    :size="status === 'ready' ? '4xl' : 'xl'"
    @update:model-value="close"
  >
    <p v-if="asset" class="mb-3 text-sm text-muted [overflow-wrap:anywhere]">
      {{
        t(
          'Personal terminal for {account} on {asset}. Closing this window disconnects the session.',
          { account: asset.account, asset: asset.asset_id },
        )
      }}
    </p>
    <p v-else class="mb-3 text-sm text-muted">
      {{
        t(
          'Personal JumpServer terminal. This account can access multiple assets. Closing this window disconnects the session.',
        )
      }}
    </p>
    <SshChallengePanel v-if="status === 'connecting' && id" :id="id" awaiting />
    <p v-else-if="status === 'connecting'" class="text-sm text-muted">
      {{ t('Waiting for the SSH server…') }}
    </p>
    <BaseFeedback v-if="status === 'failed'" tone="danger">{{
      t('Could not connect to the JumpServer terminal. Check the application and try again.')
    }}</BaseFeedback>
    <p v-if="status === 'closed'" role="status" class="text-muted">
      {{ t('Terminal disconnected.') }}
    </p>
    <div
      v-show="status === 'ready'"
      ref="view"
      class="h-[55dvh] min-h-56 min-w-0 overflow-hidden rounded-lg bg-[#111113] p-2"
      :aria-label="t('Personal terminal')"
      @keydown.stop
    />
    <template v-if="status === 'ready'" #footer
      ><BaseButton variant="danger" @click="close">{{ t('Disconnect') }}</BaseButton></template
    >
  </BaseModal>
</template>
