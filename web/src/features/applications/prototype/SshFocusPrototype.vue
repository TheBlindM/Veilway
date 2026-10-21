<!-- THROWAWAY variant C: list + selected connection, with one contextual next action. -->
<script setup lang="ts">
import { computed, ref } from 'vue'
import { statusLabels, type DemoSshApplication } from './ssh-console-model'
const props = defineProps<{
  applications: DemoSshApplication[]
  credentialName: (id: string) => string
}>()
const emit = defineEmits<{ select: [id: string] }>()
const selectedId = ref('')
const selected = computed(
  () => props.applications.find((a) => a.id === selectedId.value) ?? props.applications[0],
)
</script>
<template>
  <div class="sc-focus">
    <div class="sc-focus-list">
      <button
        v-for="app in applications"
        :key="app.id"
        :class="{ selected: selected?.id === app.id }"
        @click="selectedId = app.id"
      >
        <strong>{{ app.name }}</strong
        ><small>{{ app.host }}</small
        ><span :class="['sc-status', app.status]">{{ statusLabels[app.status] }}</span>
      </button>
    </div>
    <article v-if="selected" class="sc-focus-body">
      <span class="sc-ssh">&gt;_ SSH</span>
      <h2>{{ selected.name }}</h2>
      <p class="sc-address">{{ selected.user }}@{{ selected.host }}:{{ selected.port }}</p>
      <dl class="sc-facts">
        <div>
          <dt>登录凭证</dt>
          <dd>{{ credentialName(selected.credential) }}</dd>
        </div>
        <div>
          <dt>应用状态</dt>
          <dd>{{ statusLabels[selected.status] }}</dd>
        </div>
        <div>
          <dt>允许操作</dt>
          <dd>执行命令 · 使用远端账号的实际权限</dd>
        </div>
      </dl>
      <p class="sc-muted">
        {{
          selected.status === 'review'
            ? '连接身份发生变化，原有 Agent 的新调用已暂停。'
            : selected.status === 'draft'
              ? '配置已保留，检测通过后才能授予访问。'
              : '管理访问，或查看连接与调用结果。'
        }}
      </p>
      <button class="sc-button primary" @click="emit('select', selected.id)">
        {{ selected.status === 'ready' ? '管理应用与访问' : '继续配置' }}
      </button>
    </article>
  </div>
</template>
