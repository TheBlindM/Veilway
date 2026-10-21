<!-- THROWAWAY: selected application overview, organized as compact cards. -->
<script setup lang="ts">
import {
  applicationTypes,
  connectionLabel,
  permissions,
  type ApplicationKind,
  type PrototypeApplication,
} from './model'
defineProps<{ applications: PrototypeApplication[]; query: string }>()
const emit = defineEmits<{
  create: [kind?: ApplicationKind]
  select: [id: string]
  query: [value: string]
}>()
</script>
<template>
  <section class="prototype-overview">
    <header class="p-page-header">
      <div>
        <p class="p-eyebrow">YOUR APPLICATIONS</p>
        <h1>应用</h1>
        <p class="p-muted">连接你的资源，决定 Agent 可以做什么。</p>
      </div>
      <button class="p-button primary" @click="emit('create')">＋ 创建应用</button>
    </header>
    <div class="p-toolbar">
      <label class="p-search"
        ><span aria-hidden="true">⌕</span
        ><input
          :value="query"
          aria-label="搜索应用"
          placeholder="搜索应用名称、类型或地址"
          @input="emit('query', ($event.target as HTMLInputElement).value)" /></label
      ><span class="p-muted">{{ applications.length }} 个应用</span>
    </div>
    <div v-if="applications.length" class="p-card-grid">
      <button
        v-for="app in applications"
        :key="app.id"
        class="p-app-card"
        @click="emit('select', app.id)"
      >
        <div class="p-row">
          <span class="p-type-mark" :class="app.kind">{{ applicationTypes[app.kind].mark }}</span
          ><span class="p-badge" :class="app.enabled ? 'positive' : ''">{{
            app.enabled ? '已启用' : '已停用'
          }}</span>
        </div>
        <h2>{{ app.name }}</h2>
        <p class="p-endpoint">{{ app.host }}:{{ app.port }}</p>
        <div class="p-app-permissions">
          <span class="p-eyebrow">允许操作</span>
          <p>{{ permissions(app) }}</p>
        </div>
        <footer class="p-row">
          <span :class="['p-connection', app.connection]">{{ connectionLabel(app) }}</span
          ><span class="p-card-arrow">管理应用 ↗</span>
        </footer>
      </button>
    </div>
    <div v-else class="p-empty">
      <h2>没有匹配的应用</h2>
      <p>换一个关键词，或创建你的第一个应用。</p>
      <button class="p-button" @click="emit('query', '')">清空搜索</button>
    </div>
    <aside class="p-quiet-note">
      <span class="p-note-icon">⌁</span>
      <div>
        <strong>一次接入，使用已授权的应用</strong>
        <p>Agent 自动处理认证与连接；你管理应用的访问范围。</p>
      </div>
    </aside>
  </section>
</template>
