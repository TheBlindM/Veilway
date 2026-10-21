<script setup lang="ts">
import { t } from '../../lib/i18n'
import LocaleSwitcher from '../../components/base/LocaleSwitcher.vue'
import { computed, onMounted, ref, useId } from 'vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import { useTheme } from '../../lib/theme'
import { authState } from '../../lib/auth-session'
import { api } from '../../lib/api'
import ExecutionLogSettings from './ExecutionLogSettings.vue'

const { preference, resolved, setTheme } = useTheme()
const themeGroup = useId()
const options = [
  { value: 'light', label: 'Light', icon: 'sun' },
  { value: 'dark', label: 'Dark', icon: 'moon' },
  { value: 'system', label: 'System', icon: 'monitor' },
] as const

const isAdmin = computed(
  () => authState.user?.role === 'platform_admin' || authState.mode === 'bootstrap',
)
const allowRegistration = ref(false)
const loadingSettings = ref(false)
const savingSettings = ref(false)
const settingsMessage = ref('')
const settingsError = ref('')

const sections = computed(() => [
  { id: 'settings-appearance', label: 'Appearance' },
  { id: 'settings-language', label: 'Language' },
  { id: 'settings-logging', label: 'Workspace logs' },
  ...(isAdmin.value ? [{ id: 'settings-platform', label: 'Platform settings' }] : []),
])

async function fetchSettings() {
  if (!isAdmin.value) return
  loadingSettings.value = true
  settingsError.value = ''
  try {
    const res = await api.getSystemSettings()
    allowRegistration.value = res.allow_registration
  } catch (e) {
    settingsError.value = e instanceof Error ? e.message : 'Failed to load system settings'
  } finally {
    loadingSettings.value = false
  }
}

async function toggleRegistration(val: boolean) {
  savingSettings.value = true
  settingsMessage.value = ''
  settingsError.value = ''
  try {
    const res = await api.updateSystemSettings({ allow_registration: val })
    allowRegistration.value = res.allow_registration
    settingsMessage.value = 'Settings saved successfully.'
    setTimeout(() => {
      settingsMessage.value = ''
    }, 3000)
  } catch (e) {
    // Revert state on failure
    allowRegistration.value = !val
    settingsError.value = e instanceof Error ? e.message : 'Failed to update settings'
  } finally {
    savingSettings.value = false
  }
}

onMounted(() => {
  if (isAdmin.value) {
    void fetchSettings()
  }
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Settings')"
      :description="t('Make this workspace comfortable to use.')"
      :eyebrow="t('Your console')"
    />
    <div class="grid items-start gap-6 xl:grid-cols-[200px_1fr]">
      <!-- Section index replaces duplicate left-hand headings, which repeated the
           card titles one column over. -->
      <nav
        :aria-label="t('Settings sections')"
        class="xl:sticky xl:top-2 xl:-mt-1"
      >
        <ul class="flex flex-wrap gap-1.5 xl:flex-col xl:gap-1">
          <li v-for="section in sections" :key="section.id">
            <a
              :href="`#${section.id}`"
              class="inline-flex min-h-11 w-full items-center rounded-lg px-3 text-xs font-medium text-muted transition hover:bg-surface-2 hover:text-ink xl:min-h-9"
              >{{ t(section.label) }}</a
            >
          </li>
        </ul>
      </nav>
      <div class="grid gap-6">
        <BaseCard
          id="settings-appearance"
          :title="t('Color theme')"
          :description="t('Choose how Veilway looks on this device.')"
        >
          <fieldset>
            <legend class="sr-only">{{ t('Color theme') }}</legend>
            <div class="grid grid-cols-3 gap-2 sm:gap-4">
              <label v-for="option in options" :key="option.value" class="theme-choice">
                <input
                  type="radio"
                  :name="themeGroup"
                  :value="option.value"
                  :checked="preference === option.value"
                  @change="setTheme(option.value)"
                />
                <span
                  class="theme-preview"
                  :class="`theme-preview-${option.value}`"
                  aria-hidden="true"
                >
                  <span class="theme-preview-sidebar space-y-2 p-1.5"
                    ><span class="block h-1.5 w-2/3 rounded bg-[#7696f5]" /><span
                      class="block h-1 rounded bg-[var(--preview-ink)]" /><span
                      class="block h-1 w-2/3 rounded bg-[var(--preview-ink)]"
                  /></span>
                  <span class="flex min-w-0 flex-col gap-2 py-1"
                    ><span class="h-2 w-2/3 rounded bg-[var(--preview-ink)]" /><span
                      class="theme-preview-card flex-1" /><span class="theme-preview-card h-5"
                  /></span>
                </span>
                <span
                  class="mt-3 mb-1 flex items-center justify-between gap-1 px-1 text-xs font-semibold text-ink"
                  ><span class="flex items-center gap-1.5"
                    ><BaseIcon :name="option.icon" :size="14" class="hidden sm:block" />{{
                      t(option.label)
                    }}</span
                  ><BaseIcon
                    v-if="preference === option.value"
                    name="check"
                    :size="14"
                    class="text-accent"
                /></span>
              </label>
            </div>
          </fieldset>
          <div class="mt-6 flex items-start gap-2.5 rounded-lg bg-surface-2/70 p-3.5">
            <BaseIcon name="monitor" :size="16" class="mt-0.5 text-muted" />
            <div>
              <p class="text-xs text-ink" role="status">
                {{
                  t(
                    preference === 'system'
                      ? 'Currently using {theme} appearance from your device.'
                      : 'Currently using {theme} appearance.',
                    { theme: t(resolved) },
                  )
                }}
              </p>
              <p class="mt-1 text-xs leading-relaxed text-muted">
                {{ t('Your preference is saved in this browser.') }}
              </p>
            </div>
          </div>
        </BaseCard>
        <BaseCard
          id="settings-language"
          :title="t('Language')"
          :description="t('Choose the language used throughout the console.')"
        >
          <LocaleSwitcher />
          <p class="mt-3 text-xs leading-relaxed text-muted">
            {{ t('Changes apply immediately and are saved in this browser.') }}
          </p>
        </BaseCard>
        <ExecutionLogSettings id="settings-logging" />
        <BaseCard
          v-if="isAdmin"
          id="settings-platform"
          :title="t('User registration')"
          :description="t('Control whether new users can register on the login page.')"
        >
          <div class="space-y-4">
            <BaseSwitch
              :model-value="allowRegistration"
              :label="t('Allow user registration')"
              :hint="
                t(
                  'When enabled, anyone can create an account and personal workspace on the sign-in page. When disabled, users can only join via workspace invitations or admin creation.',
                )
              "
              :disabled="loadingSettings || savingSettings"
              @update:model-value="toggleRegistration"
            />
            <p v-if="settingsMessage" role="status" class="text-xs font-medium text-accent">
              {{ t(settingsMessage) }}
            </p>
            <p v-if="settingsError" role="alert" class="text-xs font-medium text-danger">
              {{ t(settingsError) }}
            </p>
          </div>
        </BaseCard>
      </div>
    </div>
  </div>
</template>
