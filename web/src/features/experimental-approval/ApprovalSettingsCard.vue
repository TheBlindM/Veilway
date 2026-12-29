<script setup lang="ts">
import { onMounted, ref } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import { setExperimentalApprovalEnabled } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import {
  experimentalApprovalApi,
  type AiConnectivityTestResult,
  type ExperimentalApprovalSettings,
} from './api'

const loading = ref(false)
const saving = ref(false)
const testing = ref(false)
const enabled = ref(false)
const aiEnabled = ref(false)
const endpointUrl = ref('')
const model = ref('')
const apiKeyInput = ref('')
const hasApiKey = ref(false)
const clearSavedKey = ref(false)
const includeRedactedSummary = ref(false)
const envFallbackConfigured = ref(false)

const message = ref('')
const error = ref('')
const testResult = ref<AiConnectivityTestResult | null>(null)

function applyView(view: ExperimentalApprovalSettings) {
  enabled.value = view.enabled
  aiEnabled.value = view.ai_enabled
  endpointUrl.value = view.endpoint_url
  model.value = view.model
  hasApiKey.value = view.has_api_key
  includeRedactedSummary.value = view.include_redacted_summary
  envFallbackConfigured.value = Boolean(view.env_fallback_configured)
  apiKeyInput.value = ''
  clearSavedKey.value = false
  setExperimentalApprovalEnabled(view.enabled)
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const view = await experimentalApprovalApi.getSettings()
    applyView(view)
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to load experimental guard settings.'
  } finally {
    loading.value = false
  }
}

async function save() {
  saving.value = true
  message.value = ''
  error.value = ''
  try {
    const updated = await experimentalApprovalApi.updateSettings({
      enabled: enabled.value,
      ai_enabled: aiEnabled.value,
      endpoint_url: endpointUrl.value.trim(),
      model: model.value.trim(),
      ...(apiKeyInput.value.trim() ? { api_key: apiKeyInput.value.trim() } : {}),
      ...(clearSavedKey.value ? { clear_api_key: true } : {}),
      include_redacted_summary: includeRedactedSummary.value,
    })
    applyView(updated)
    message.value = 'Experimental operation guard settings saved.'
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to save experimental guard settings.'
  } finally {
    saving.value = false
  }
}

async function runAiTest() {
  testing.value = true
  testResult.value = null
  error.value = ''
  try {
    testResult.value = await experimentalApprovalApi.testAi({
      ...(endpointUrl.value.trim() ? { endpoint_url: endpointUrl.value.trim() } : {}),
      ...(model.value.trim() ? { model: model.value.trim() } : {}),
      ...(apiKeyInput.value.trim() ? { api_key: apiKeyInput.value.trim() } : {}),
    })
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'AI reviewer connectivity check failed.'
  } finally {
    testing.value = false
  }
}

onMounted(() => {
  void load()
})
</script>

<template>
  <BaseCard
    id="settings-experimental-approval"
    :title="t('Operation guard & online approval (Beta)')"
  >
    <div class="grid gap-5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <p class="max-w-2xl text-sm leading-relaxed text-muted">
          {{
            t(
              'Enable isolated per-application L7 operation guards, versioned permission templates, AI risk review, and 60-second online approval. Standard applications remain on the zero-overhead transparent relay path.',
            )
          }}
        </p>
        <BaseTag tone="neutral">Beta</BaseTag>
      </div>

      <BaseSwitch
        v-model="enabled"
        data-testid="experimental-approval-global-toggle"
        :label="t('Enable operation guard & online approval (Beta)')"
        :disabled="loading || saving"
      />

      <p class="rounded-lg bg-surface-2/70 p-3 text-xs leading-relaxed text-muted">
        {{
          t(
            'Fail-Closed protection: if you turn off this global switch while an application still has experimental guard enabled, new connections to that application are blocked until its owner unchecks the guard or this switch is re-enabled.',
          )
        }}
      </p>

      <div class="grid gap-4 border-t border-line pt-4">
        <div class="flex items-center justify-between gap-2">
          <h3 class="text-sm font-semibold text-ink">
            {{ t('OpenAI-compatible AI risk reviewer') }}
          </h3>
          <BaseTag v-if="hasApiKey && !clearSavedKey" tone="success">{{
            t('API key encrypted')
          }}</BaseTag>
        </div>

        <BaseSwitch
          v-model="aiEnabled"
          :label="t('Enable AI risk classification for guarded operations')"
          :disabled="loading || saving"
        />

        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            v-model="endpointUrl"
            :label="t('Chat completions endpoint URL')"
            placeholder="https://api.openai.com/v1/chat/completions"
            :disabled="loading || saving"
          />
          <BaseInput
            v-model="model"
            :label="t('Model name')"
            placeholder="gpt-4o-mini"
            :disabled="loading || saving"
          />
        </div>

        <div class="grid gap-2">
          <BaseInput
            v-model="apiKeyInput"
            type="password"
            autocomplete="new-password"
            :label="t('API key')"
            :placeholder="
              hasApiKey && !clearSavedKey ? t('Leave blank to keep stored encrypted key') : 'sk-…'
            "
            :disabled="loading || saving"
          />
          <div v-if="hasApiKey" class="flex items-center gap-3 text-xs">
            <button
              type="button"
              class="font-medium text-danger hover:underline"
              @click="clearSavedKey = !clearSavedKey"
            >
              {{
                clearSavedKey
                  ? t('Keep existing stored API key')
                  : t('Clear stored API key on save')
              }}
            </button>
          </div>
        </div>

        <BaseSwitch
          v-model="includeRedactedSummary"
          :label="t('Include literal-stripped operation skeleton in AI requests')"
          :disabled="loading || saving"
        />
        <p class="text-xs text-muted">
          {{
            t(
              'Off by default: sends only protocol, operation group, and session allow/deny counts (zero SQL or command text). Turn on only for trusted private models; credentials and literal values are always stripped.',
            )
          }}
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-3">
        <BaseButton
          type="button"
          data-testid="save-experimental-approval-settings"
          :loading="saving"
          :disabled="loading"
          @click="save"
        >
          {{ t('Save experimental settings') }}
        </BaseButton>
        <BaseButton
          type="button"
          variant="secondary"
          data-testid="test-ai-connectivity"
          :loading="testing"
          :disabled="
            loading || saving || ((!endpointUrl.trim() || !model.trim()) && !envFallbackConfigured)
          "
          @click="runAiTest"
        >
          {{ t('Test AI connectivity') }}
        </BaseButton>
      </div>

      <p v-if="message" role="status" class="text-xs font-medium text-accent">
        {{ t(message) }}
      </p>
      <p v-if="error" role="alert" class="text-xs font-medium text-danger">
        {{ t(error) }}
      </p>
      <div
        v-if="testResult"
        role="status"
        class="rounded-lg border border-line bg-surface-2/60 p-3 text-xs"
      >
        <p :class="testResult.ok ? 'font-semibold text-ok' : 'font-semibold text-danger'">
          {{ testResult.message }}
        </p>
        <p v-if="testResult.verdict" class="mt-1 text-muted">
          {{
            t('Verdict: {verdict} ({ms} ms)', {
              verdict: testResult.verdict,
              ms: testResult.latency_ms,
            })
          }}
        </p>
      </div>
    </div>
  </BaseCard>
</template>
