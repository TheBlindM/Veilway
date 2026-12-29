<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCard from '../../components/base/BaseCard.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import { personalWorkspace } from '../../app/workspace'
import { api, type ApplicationDetail, type ApplicationSummary } from '../../lib/api'
import { t } from '../../lib/i18n'
import {
  experimentalApprovalApi,
  familyForGuardPolicy,
  groupsForFamily,
  type ExperimentalApprovalConfig,
  type PermissionTemplate,
} from './api'

const templates = ref<PermissionTemplate[]>([])
const guardedApps = ref<Array<{ summary: ApplicationSummary; detail: ApplicationDetail }>>([])
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const notice = ref('')

const familyFilter = ref('')
const editingTemplateId = ref<string>('')
const templateName = ref('')
const templateFamily = ref<'sql' | 'redis' | 'http' | 'shell' | 'fixed'>('sql')
const denyGroups = ref<string[]>([])
const approveGroups = ref<string[]>([])
const aiCheck = ref(false)

const bindTargetAppId = ref('')
const bindTemplateKey = ref('')
const bindFollowLatest = ref(true)

const availableGroups = computed(() => groupsForFamily(templateFamily.value))

const latestTemplates = computed(() => {
  const byId = new Map<string, PermissionTemplate>()
  for (const item of templates.value) {
    const prev = byId.get(item.id)
    if (!prev || item.version > prev.version) byId.set(item.id, item)
  }
  return [...byId.values()].filter(
    (tpl) => !familyFilter.value || tpl.family === familyFilter.value,
  )
})

function toggleGroup(target: 'deny' | 'approve', group: string) {
  if (target === 'deny') {
    if (denyGroups.value.includes(group)) {
      denyGroups.value = denyGroups.value.filter((g) => g !== group)
    } else {
      denyGroups.value = [...denyGroups.value, group]
      approveGroups.value = approveGroups.value.filter((g) => g !== group)
    }
  } else {
    if (approveGroups.value.includes(group)) {
      approveGroups.value = approveGroups.value.filter((g) => g !== group)
    } else {
      approveGroups.value = [...approveGroups.value, group]
      denyGroups.value = denyGroups.value.filter((g) => g !== group)
    }
  }
}

function startNewVersion(tpl: PermissionTemplate) {
  editingTemplateId.value = tpl.id
  templateName.value = tpl.name
  templateFamily.value = tpl.family as typeof templateFamily.value
  denyGroups.value = [...tpl.rules.deny]
  approveGroups.value = [...tpl.rules.approve]
  aiCheck.value = tpl.rules.ai
}

function resetEditor() {
  editingTemplateId.value = ''
  templateName.value = ''
  denyGroups.value = []
  approveGroups.value = []
  aiCheck.value = false
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const res = await experimentalApprovalApi.listTemplates()
    templates.value = res.templates
    const slug = personalWorkspace.value?.slug
    if (slug) {
      const summaries = await api.listApplications(slug)
      const details = await Promise.all(
        summaries.map(async (s) => ({
          summary: s,
          detail: await api.getApplication(slug, s.id),
        })),
      )
      guardedApps.value = details.filter(({ detail }) => {
        const exp = detail.config?.experimental_approval as ExperimentalApprovalConfig | undefined
        return Boolean(exp?.enabled && exp.policy)
      })
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to load permission templates.'
  } finally {
    loading.value = false
  }
}

async function publish() {
  if (!templateName.value.trim()) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const created = await experimentalApprovalApi.publishTemplate({
      ...(editingTemplateId.value ? { template_id: editingTemplateId.value } : {}),
      name: templateName.value.trim(),
      family: templateFamily.value,
      rules: {
        deny: denyGroups.value,
        approve: approveGroups.value,
        ai: aiCheck.value,
      },
    })
    notice.value = t('Published template "{name}" v{version}.', {
      name: created.name,
      version: created.version,
    })
    resetEditor()
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to publish permission template.'
  } finally {
    saving.value = false
  }
}

async function bindSelectedApplication() {
  const slug = personalWorkspace.value?.slug
  if (!slug || !bindTargetAppId.value || !bindTemplateKey.value) return
  const [templateId, verStr] = bindTemplateKey.value.split('@')
  const target = guardedApps.value.find((a) => a.detail.id === bindTargetAppId.value)
  if (!templateId || !verStr || !target) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    await experimentalApprovalApi.updateApplicationTemplateBinding(slug, target.detail.id, {
      action: 'bind',
      template_id: templateId,
      version: Number(verStr),
      follow_latest: bindFollowLatest.value,
      expected_config_version: target.detail.config_version,
    })
    notice.value = 'Template binding updated.'
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to bind permission template.'
  } finally {
    saving.value = false
  }
}

async function unbindApplication(app: ApplicationDetail) {
  const slug = personalWorkspace.value?.slug
  if (!slug) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    await experimentalApprovalApi.updateApplicationTemplateBinding(slug, app.id, {
      action: 'unbind',
      expected_config_version: app.config_version,
    })
    notice.value = 'Template unbound while preserving merged restrictions.'
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to unbind permission template.'
  } finally {
    saving.value = false
  }
}

function appBinding(app: ApplicationDetail) {
  const exp = app.config?.experimental_approval as ExperimentalApprovalConfig | undefined
  return exp?.template_binding ?? null
}

function compatibleTemplateOptions(app: ApplicationDetail) {
  const exp = app.config?.experimental_approval as ExperimentalApprovalConfig | undefined
  const fam = familyForGuardPolicy(exp?.policy)
  return templates.value
    .filter((tpl) => tpl.family === fam)
    .map((tpl) => ({
      value: `${tpl.id}@${tpl.version}`,
      label: `${tpl.name} · v${tpl.version}${tpl.builtin ? ` (${t('Built-in')})` : ''}`,
    }))
}

onMounted(() => {
  void load()
})
</script>

<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Permission templates')"
      :description="
        t(
          'Reuse versioned operation-group restrictions across guarded applications (Beta). Templates only tighten application rules.',
        )
      "
    >
      <template #actions>
        <BaseSelect
          v-model="familyFilter"
          compact
          class="w-44"
          :aria-label="t('Protocol family')"
          :options="[
            { value: '', label: t('All families') },
            { value: 'sql', label: 'SQL (MySQL / PostgreSQL)' },
            { value: 'redis', label: 'Redis' },
            { value: 'http', label: 'HTTP' },
            { value: 'shell', label: t('Controlled shell') },
            { value: 'fixed', label: t('Fixed SSH') },
          ]"
        />
      </template>
    </BasePageHeader>

    <div class="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
      <BaseCard :title="t('Available templates')">
        <div class="grid gap-3">
          <div
            v-for="tpl in latestTemplates"
            :key="`${tpl.id}:${tpl.version}`"
            class="flex flex-col gap-2 rounded-lg border border-line p-3.5"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-sm font-semibold text-ink">{{ tpl.name }}</span>
                <BaseTag tone="neutral">{{ tpl.family }} · v{{ tpl.version }}</BaseTag>
                <BaseTag v-if="tpl.builtin" tone="neutral">{{ t('Built-in') }}</BaseTag>
              </div>
              <BaseButton
                v-if="!tpl.builtin"
                size="sm"
                variant="secondary"
                @click="startNewVersion(tpl)"
              >
                {{ t('New version') }}
              </BaseButton>
            </div>
            <div class="flex flex-wrap gap-1.5 text-xs text-muted">
              <span v-if="tpl.rules.deny.length">
                {{ t('Deny') }}: {{ tpl.rules.deny.join(', ') }}
              </span>
              <span v-if="tpl.rules.approve.length">
                {{ t('Human approval') }}: {{ tpl.rules.approve.join(', ') }}
              </span>
              <span v-if="tpl.rules.ai">{{ t('AI risk review enabled') }}</span>
              <span v-if="!tpl.rules.deny.length && !tpl.rules.approve.length && !tpl.rules.ai">
                {{ t('Baseline protocol guard only') }}
              </span>
            </div>
          </div>
        </div>
      </BaseCard>

      <div class="grid content-start gap-6">
        <BaseCard
          :title="
            editingTemplateId ? t('Publish new template version') : t('Create custom template')
          "
        >
          <div class="grid gap-4">
            <BaseInput
              v-model="templateName"
              :label="t('Template name')"
              :placeholder="t('Production SQL review')"
            />
            <BaseSelect
              v-model="templateFamily"
              :label="t('Protocol family')"
              :disabled="Boolean(editingTemplateId)"
              :options="[
                { value: 'sql', label: 'SQL (MySQL / PostgreSQL)' },
                { value: 'redis', label: 'Redis' },
                { value: 'http', label: 'HTTP' },
                { value: 'shell', label: t('Controlled shell') },
                { value: 'fixed', label: t('Fixed SSH') },
              ]"
              @update:model-value="
                () => {
                  denyGroups = []
                  approveGroups = []
                }
              "
            />

            <div class="grid gap-2">
              <p class="text-xs font-semibold text-ink">{{ t('Operation group rules') }}</p>
              <div
                v-for="group in availableGroups"
                :key="group"
                class="flex items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-xs"
              >
                <span class="font-mono font-medium text-ink">{{ group }}</span>
                <div class="flex items-center gap-2">
                  <button
                    type="button"
                    class="rounded px-2 py-1 font-medium transition"
                    :class="
                      approveGroups.includes(group)
                        ? 'bg-accent-dim text-accent'
                        : 'bg-surface-2 text-muted hover:text-ink'
                    "
                    @click="toggleGroup('approve', group)"
                  >
                    {{ t('Require approval') }}
                  </button>
                  <button
                    type="button"
                    class="rounded px-2 py-1 font-medium transition"
                    :class="
                      denyGroups.includes(group)
                        ? 'bg-danger/15 text-danger'
                        : 'bg-surface-2 text-muted hover:text-ink'
                    "
                    @click="toggleGroup('deny', group)"
                  >
                    {{ t('Deny') }}
                  </button>
                </div>
              </div>
            </div>

            <BaseSwitch v-model="aiCheck" :label="t('Require AI risk classification')" />

            <div class="flex items-center gap-2">
              <BaseButton
                data-testid="publish-template-btn"
                :loading="saving"
                :disabled="!templateName.trim()"
                @click="publish"
              >
                {{ editingTemplateId ? t('Publish new version') : t('Create template') }}
              </BaseButton>
              <BaseButton v-if="editingTemplateId" variant="ghost" @click="resetEditor">
                {{ t('Cancel') }}
              </BaseButton>
            </div>
          </div>
        </BaseCard>

        <BaseCard v-if="guardedApps.length" :title="t('Guarded application bindings')">
          <div class="grid gap-4">
            <div
              v-for="{ detail } in guardedApps"
              :key="detail.id"
              class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line p-3 text-xs"
            >
              <div>
                <p class="font-semibold text-ink">{{ detail.name }}</p>
                <p class="text-muted">
                  <template v-if="appBinding(detail)">
                    {{ appBinding(detail)!.template_id }} · v{{ appBinding(detail)!.version }} ({{
                      appBinding(detail)!.follow_latest ? t('Follow latest') : t('Pinned version')
                    }})
                  </template>
                  <template v-else>{{ t('No template bound') }}</template>
                </p>
              </div>
              <BaseButton
                v-if="appBinding(detail)"
                size="sm"
                variant="ghost"
                :disabled="saving"
                @click="unbindApplication(detail)"
              >
                {{ t('Unbind (keep rules)') }}
              </BaseButton>
            </div>

            <div class="grid gap-3 border-t border-line pt-3">
              <BaseSelect
                v-model="bindTargetAppId"
                :label="t('Application')"
                :options="
                  guardedApps.map(({ detail }) => ({ value: detail.id, label: detail.name }))
                "
              />
              <BaseSelect
                v-if="bindTargetAppId"
                v-model="bindTemplateKey"
                :label="t('Template version')"
                :options="
                  compatibleTemplateOptions(
                    guardedApps.find((a) => a.detail.id === bindTargetAppId)!.detail,
                  )
                "
              />
              <BaseSwitch
                v-model="bindFollowLatest"
                :label="t('Follow latest template version automatically')"
              />
              <BaseButton
                variant="secondary"
                :disabled="saving || !bindTargetAppId || !bindTemplateKey"
                @click="bindSelectedApplication"
              >
                {{ t('Bind template') }}
              </BaseButton>
            </div>
          </div>
        </BaseCard>
      </div>
    </div>

    <p v-if="notice" role="status" class="mt-4 text-xs font-medium text-accent">
      {{ notice }}
    </p>
    <p v-if="error" role="alert" class="mt-4 text-xs font-medium text-danger">
      {{ t(error) }}
    </p>
  </div>
</template>
