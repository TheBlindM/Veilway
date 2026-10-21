<!-- THROWAWAY variant A: application overview, preserving the previously chosen card direction. -->
<script setup lang="ts">
import { statusLabels, type DemoSshApplication } from './ssh-console-model'
defineProps<{ applications: DemoSshApplication[]; credentialName: (id: string) => string }>()
const emit = defineEmits<{ select: [id: string] }>()
</script>
<template>
  <div class="sc-cards">
    <button
      v-for="app in applications"
      :key="app.id"
      class="sc-card"
      @click="emit('select', app.id)"
    >
      <div class="sc-line">
        <span class="sc-ssh">&gt;_ SSH</span
        ><span :class="['sc-status', app.status]">{{ statusLabels[app.status] }}</span>
      </div>
      <h2>{{ app.name }}</h2>
      <p class="sc-address">{{ app.user }}@{{ app.host }}:{{ app.port }}</p>
      <p class="sc-muted">凭证 · {{ credentialName(app.credential) }}</p>
      <p v-if="app.status === 'review'" class="sc-warning">访问已暂停，检测后确认恢复</p>
      <p v-else-if="app.error" class="sc-warning">{{ app.error }}</p>
      <p v-else class="sc-muted">
        {{
          app.check === 'checking'
            ? '正在检测连接…'
            : app.check === 'passed'
              ? '连接检测通过 · 按远端账号权限执行命令'
              : '尚未检测连接'
        }}
      </p>
      <footer>管理应用 <span>↗</span></footer>
    </button>
  </div>
</template>
