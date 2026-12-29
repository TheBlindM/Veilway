<script setup lang="ts">
import { t } from '../../lib/i18n'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import SshChallengePanel from './SshChallengePanel.vue'

defineProps<{ pending?: { challenge?: string } }>()
const emit = defineEmits<{ cancel: [] }>()
</script>

<template>
  <BaseModal
    v-if="pending"
    :model-value="true"
    :title="t('Verify SSH connection')"
    :dismissible="false"
    size="xl"
  >
    <SshChallengePanel v-if="pending.challenge" :id="pending.challenge" />
    <p v-else class="text-sm text-muted" role="status">{{ t('Waiting for the SSH server…') }}</p>
    <template #footer>
      <BaseButton type="button" variant="secondary" @click="emit('cancel')">{{
        t('Cancel check')
      }}</BaseButton>
    </template>
  </BaseModal>
</template>
