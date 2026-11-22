<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ApplicationDetail, ApplicationTypeView, Workspace } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseModal from '../../components/base/BaseModal.vue'
import ApplicationForm from './ApplicationForm.vue'
import type { ApplicationSaveOutcome } from './useApplications'
import type { ApplicationTemplate } from '../../lib/application-copy'

/**
 * Edit dialog for an application. The form (fields, connection
 * route, credential bindings and submit) is shared with the standalone create
 * page; this component only supplies the dialog chrome and the edited row.
 */
const props = defineProps<{
  workspace: Workspace
  types: ApplicationTypeView[]
  editing?: ApplicationDetail | null
  prefill?: ApplicationTemplate | null
}>()
const open = defineModel<boolean>({ default: false })
const saving = ref(false)
const emit = defineEmits<{ saved: [outcome: ApplicationSaveOutcome, id: string]; changed: [] }>()

const selectedType = computed(() => {
  if (props.editing) {
    return (
      props.editing.application_type ??
      props.types.find((candidate) => candidate.type_id === props.editing?.type_id) ??
      null
    )
  }
  return props.prefill
    ? (props.types.find((candidate) => candidate.type_id === props.prefill?.type_id) ?? null)
    : (props.types[0] ?? null)
})

function saved(outcome: ApplicationSaveOutcome, id: string) {
  open.value = false
  emit('saved', outcome, id)
}
function cancel() {
  open.value = false
}
</script>

<template>
  <BaseModal
    v-model="open"
    :title="editing ? t('Edit application') : t('New application')"
    size="2xl"
    :dismissible="!saving"
    pin-actions
    close-icon
  >
    <template #default="modal">
      <ApplicationForm
        v-if="open && selectedType"
        v-model:busy="saving"
        :actions-target="modal?.actionsTarget"
        :workspace="workspace"
        :type="selectedType"
        :editing="editing"
        :prefill="prefill"
        @changed="emit('changed')"
        @saved="saved"
        @cancel="cancel"
      />
      <p v-else-if="open" role="alert" class="text-sm text-danger">
        {{ t('Select an application type.') }}
      </p>
    </template>
  </BaseModal>
</template>
