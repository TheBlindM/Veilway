<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { t } from '../../lib/i18n'

const props = defineProps<{ label: string; privateKey?: boolean }>()
const emit = defineEmits<{ loaded: [material: string] }>()
const error = ref('')
let version = 0
onBeforeUnmount(() => version++)

async function load(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  const request = ++version
  error.value = ''
  if (file.size > 128 * 1024) {
    error.value = t('Credential files must be 128 KiB or smaller.')
    return
  }
  try {
    const material = (await file.text()).trim()
    if (request !== version) return
    if (!material) {
      error.value = t('This credential file is empty.')
    } else if (
      props.privateKey &&
      /^(?:ssh-(?:ed25519|rsa)\s|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/.test(material)
    ) {
      error.value = t('SSH public key was provided instead of a private key')
    } else {
      emit('loaded', material)
    }
  } catch {
    if (request === version) error.value = t('Could not read this credential file.')
  }
}
</script>

<template>
  <div>
    <label
      class="inline-flex cursor-pointer items-center rounded-md px-2 py-1 text-xs font-medium text-accent hover:underline focus-within:ring-2 focus-within:ring-accent"
    >
      {{ t('Load from file') }}
      <input type="file" class="sr-only" :aria-label="label" @change="load" />
    </label>
    <p v-if="error" role="alert" class="text-xs text-danger">{{ error }}</p>
  </div>
</template>
