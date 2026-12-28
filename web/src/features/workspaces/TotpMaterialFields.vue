<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import { readTotpImage, totpMaterial } from '../../lib/credential-totp'
import { t } from '../../lib/i18n'

const key = ref('')
const algorithm = ref('SHA1')
const digits = ref('6')
const period = ref<number | string>(30)
const importing = ref(false)
const imported = ref(false)
const error = ref('')
let version = 0

function apply(data: NonNullable<ReturnType<typeof totpMaterial>>) {
  key.value = data.secret
  algorithm.value = data.algorithm
  digits.value = String(data.digits)
  period.value = data.period
  imported.value = true
}

function input(value: string | number | null) {
  version++
  importing.value = false
  imported.value = false
  error.value = ''
  key.value = String(value ?? '')
  if (/^otpauth:/i.test(key.value.trim())) {
    const data = totpMaterial(key.value)
    if (data) apply(data)
    else error.value = t('This setup link is invalid or uses unsupported TOTP settings.')
  }
}

async function loadImage(event: Event) {
  const field = event.target as HTMLInputElement
  const file = field.files?.[0]
  field.value = ''
  if (!file) return
  const request = ++version
  key.value = ''
  imported.value = false
  error.value = ''
  importing.value = true
  const data = await readTotpImage(file).catch(() => null)
  if (request !== version) return
  importing.value = false
  if (data) apply(data)
  else error.value = t('Choose a clear TOTP setup QR code in PNG, JPEG or WebP format up to 5 MiB.')
}

onBeforeUnmount(() => {
  version++
  key.value = ''
})
defineExpose({
  material: () => totpMaterial(key.value, algorithm.value, digits.value, period.value),
})
</script>
<template>
  <div class="grid min-w-0 gap-3">
    <BaseInput
      :model-value="key"
      :label="t('Setup key or otpauth link')"
      type="password"
      autocomplete="new-password"
      autocapitalize="off"
      spellcheck="false"
      maxlength="4096"
      :hint="t('Use the Base32 key from authenticator setup. QR images are read locally.')"
      :error="error"
      required
      @update:model-value="input"
    >
      <template #label-action>
        <label
          class="cursor-pointer rounded text-xs font-medium text-accent hover:underline focus-within:ring-2 focus-within:ring-accent"
        >
          {{ t(importing ? 'Reading QR code…' : 'Import QR image') }}
          <input
            type="file"
            class="sr-only"
            accept="image/png,image/jpeg,image/webp"
            :disabled="importing"
            @change="loadImage"
          />
        </label>
      </template>
    </BaseInput>
    <p v-if="imported" role="status" class="text-xs text-ok">
      {{ t('Setup key and settings imported.') }}
    </p>
    <div class="grid min-w-0 grid-cols-2 gap-3 sm:grid-cols-3">
      <BaseSelect
        v-model="algorithm"
        :label="t('Algorithm')"
        :options="['SHA1', 'SHA256', 'SHA512'].map((value) => ({ value, label: value }))"
      />
      <BaseSelect
        v-model="digits"
        :label="t('Digits')"
        :options="['6', '8'].map((value) => ({ value, label: value }))"
      />
      <BaseInput
        v-model="period"
        :label="t('Period (seconds)')"
        type="number"
        :min="15"
        :max="120"
        required
      />
    </div>
    <p class="text-xs text-muted">
      {{
        t(
          'Only you can use this credential. Keeping a password and its setup key in the same vault reduces the protection of two-step verification.',
        )
      }}
    </p>
  </div>
</template>
