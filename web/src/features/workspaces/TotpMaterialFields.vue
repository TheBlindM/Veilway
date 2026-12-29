<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { tryParseOtpauthUri, type TotpAlgorithm, type TotpDigits } from '../../lib/credential-totp'
import { t } from '../../lib/i18n'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'

const secret = defineModel<string>('secret', { required: true })
const algorithm = defineModel<TotpAlgorithm>('algorithm', { default: 'SHA1' })
const digits = defineModel<TotpDigits>('digits', { default: 6 })
const period = defineModel<number>('period', { default: 30 })

withDefaults(
  defineProps<{
    required?: boolean
  }>(),
  {
    required: false,
  },
)

const emit = defineEmits<{
  parsedUri: [meta: { issuer?: string; label?: string }]
}>()

const showAdvanced = ref(false)
const uriApplied = ref(false)
const hasNonDefaultParameters = computed(
  () => algorithm.value !== 'SHA1' || digits.value !== 6 || Number(period.value) !== 30,
)

watch(
  hasNonDefaultParameters,
  (nonDefault) => {
    if (nonDefault) showAdvanced.value = true
  },
  { immediate: true },
)

function handleSecretUpdate(raw: string | number | null) {
  const next = String(raw ?? '')
  uriApplied.value = false
  if (/^otpauth:\/\//i.test(next.trim())) {
    try {
      const parsed = tryParseOtpauthUri(next)
      if (parsed) {
        secret.value = parsed.secret
        algorithm.value = parsed.algorithm
        digits.value = parsed.digits
        period.value = parsed.period
        uriApplied.value = true
        if (parsed.algorithm !== 'SHA1' || parsed.digits !== 6 || parsed.period !== 30) {
          showAdvanced.value = true
        }
        emit('parsedUri', { issuer: parsed.issuer, label: parsed.label })
        return
      }
    } catch {
      // Keep raw input so submit-time validation surfaces the exact URI error.
    }
  }
  secret.value = next
}
</script>

<template>
  <div class="grid min-w-0 gap-3">
    <BaseInput
      :model-value="secret"
      data-totp-secret
      :label="t('TOTP setup key or otpauth:// URI')"
      type="password"
      autocomplete="off"
      placeholder="JBSWY3DPEHPK3PXP / otpauth://totp/…"
      :hint="
        t(
          'Paste a Base32 setup key or otpauth://totp/ URI. Encrypted at rest and never revealed again.',
        )
      "
      :required="required"
      @update:model-value="handleSecretUpdate"
    >
      <template #label-action>
        <slot name="label-action" />
      </template>
    </BaseInput>

    <p v-if="uriApplied" role="status" class="text-xs text-ok">
      {{
        t('Applied otpauth:// settings ({algorithm}, {digits} digits, {period}s).', {
          algorithm,
          digits,
          period,
        })
      }}
    </p>

    <div class="grid gap-2.5">
      <button
        type="button"
        data-totp-advanced-toggle
        class="justify-self-start text-xs font-medium text-accent hover:underline"
        @click="showAdvanced = !showAdvanced"
      >
        {{
          t(
            showAdvanced
              ? 'Hide TOTP algorithm & period'
              : 'Customize TOTP algorithm, digits & period',
          )
        }}
      </button>

      <div v-if="showAdvanced" class="grid gap-3 sm:grid-cols-3">
        <BaseSelect
          :model-value="algorithm"
          data-totp-algorithm
          :label="t('Hash algorithm')"
          :options="[
            { value: 'SHA1', label: 'SHA1' },
            { value: 'SHA256', label: 'SHA256' },
            { value: 'SHA512', label: 'SHA512' },
          ]"
          @update:model-value="algorithm = $event as TotpAlgorithm"
        />
        <BaseSelect
          :model-value="String(digits)"
          data-totp-digits
          :label="t('Digits')"
          :options="[
            { value: '6', label: '6' },
            { value: '7', label: '7' },
            { value: '8', label: '8' },
          ]"
          @update:model-value="digits = Number($event) as TotpDigits"
        />
        <BaseInput
          :model-value="String(period)"
          data-totp-period
          :label="t('Period (seconds)')"
          type="number"
          min="15"
          max="120"
          @update:model-value="period = Number($event || 30)"
        />
      </div>
    </div>
  </div>
</template>
