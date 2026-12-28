<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { personalWorkspace } from '../../app/workspace'
import { api, type CredentialSummary, type JumpSyncKind } from '../../lib/api'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import CredentialEditorModal from '../workspaces/CredentialEditorModal.vue'

const props = defineProps<{
  slug: string
  kind: JumpSyncKind | 'totp'
  username: string
  disabled: boolean
}>()
const id = defineModel<string>({ required: true })
const user = computed(() =>
  authState.mode === 'local' && personalWorkspace.value?.slug === props.slug
    ? authState.user?.id
    : undefined,
)
const create = ref(false)
const loading = ref(false)
const failed = ref(false)
const retry = ref(0)
const credentials = ref<CredentialSummary[]>([])

// The personal workspace endpoint excludes application-bound credentials.
// Recheck the material owner and kind for both lists and newly created entries.
function eligible(item: CredentialSummary) {
  return (
    !!user.value &&
    item.material_owner_id === user.value &&
    item.enabled &&
    item.kind === props.kind
  )
}
const options = computed(() =>
  credentials.value.filter(eligible).map((item) => ({ value: item.id, label: item.name })),
)
watch(
  [user, () => props.kind, () => props.slug, retry],
  async (_, previous, onCleanup) => {
    let current = true
    onCleanup(() => {
      current = false
    })
    credentials.value = []
    // Keep the saved selection when opening an existing SSH application.
    if (previous?.length) id.value = ''
    create.value = failed.value = false
    if (!user.value) return
    loading.value = true
    try {
      const items = await api.listCredentials(props.slug)
      if (current) {
        credentials.value = items
        if (!items.some((item) => item.id === id.value && eligible(item))) id.value = ''
      }
    } catch {
      if (current) failed.value = true
    } finally {
      if (current) loading.value = false
    }
  },
  { immediate: true },
)
function saved(item: CredentialSummary) {
  if (!eligible(item)) {
    failed.value = true
    return
  }
  credentials.value.unshift(item)
  failed.value = false
  id.value = item.id
}
</script>

<template>
  <BaseSelect
    v-model="id"
    :label="t(kind === 'totp' ? 'TOTP credential' : 'Personal credential')"
    :options="options"
    :searchable="options.length > 6"
    :disabled="disabled || loading || !options.length"
    :placeholder="
      t(
        loading
          ? 'Loading credentials…'
          : options.length
            ? 'Choose a credential'
            : 'No matching credentials',
      )
    "
    required
  >
    <template #label-action>
      <BaseButton
        variant="ghost"
        size="sm"
        class="!text-accent"
        :disabled="disabled || !user || loading"
        @click="create = true"
      >
        <BaseIcon name="plus" :size="14" />{{ t('New credential') }}
      </BaseButton>
    </template>
  </BaseSelect>
  <div v-if="failed" class="flex flex-wrap items-center gap-2 text-xs text-danger" role="alert">
    {{ t('Could not load credentials.') }}
    <BaseButton size="sm" variant="ghost" :disabled="disabled" @click="retry++">{{
      t('Try again')
    }}</BaseButton>
  </div>
  <CredentialEditorModal
    v-if="create"
    v-model="create"
    :slug="slug"
    :accepted-kinds="[kind]"
    :initial-username="kind === 'password' ? username : ''"
    submit-label="Save and select"
    @saved="saved"
  />
</template>
