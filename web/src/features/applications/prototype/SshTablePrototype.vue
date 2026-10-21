<!-- THROWAWAY variant B: scan connections and identities in compact rows. -->
<script setup lang="ts">
import { statusLabels, type DemoSshApplication } from './ssh-console-model'
defineProps<{ applications: DemoSshApplication[]; credentialName: (id: string) => string }>()
const emit = defineEmits<{ select: [id: string] }>()
</script>
<template>
  <div class="sc-table-wrap">
    <table class="sc-table">
      <thead>
        <tr>
          <th>应用</th>
          <th>连接账号与地址</th>
          <th>凭证</th>
          <th>状态</th>
          <th><span class="sr-only">操作</span></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="app in applications" :key="app.id">
          <td>
            <strong>{{ app.name }}</strong
            ><small>SSH · 执行命令</small>
          </td>
          <td class="sc-address">{{ app.user }}@{{ app.host }}:{{ app.port }}</td>
          <td>{{ credentialName(app.credential) }}</td>
          <td>
            <span :class="['sc-status', app.status]">{{ statusLabels[app.status] }}</span
            ><small>{{
              app.check === 'checking'
                ? '检测中…'
                : app.check === 'passed'
                  ? '检测通过'
                  : app.check === 'failed'
                    ? '检测失败'
                    : '待检测'
            }}</small>
          </td>
          <td><button class="sc-button" @click="emit('select', app.id)">管理</button></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
