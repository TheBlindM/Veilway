<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { personalWorkspace } from '../../app/workspace'
import { api, describeApiError } from '../../lib/api'
import { t, formatDateTime } from '../../lib/i18n'
import {
  families,
  empty,
  title,
  groups,
  scopeLabel,
  differences,
  effective,
  type Catalog,
  type App,
  type Template,
  type Family,
  type Binding,
} from '../../lib/permissions'
import BasePageHeader from '../../components/base/BasePageHeader.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCheckbox from '../../components/base/BaseCheckbox.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import RuleEditor from './RuleEditor.vue'
const slug = computed(() => personalWorkspace.value?.slug)
const catalog = ref<Catalog>({ templates: [], applications: [], history: [] })
const busy = ref(false),
  loading = ref(false),
  error = ref(''),
  open = ref(false),
  preview = ref(false)
const mode = ref<'view' | 'publish' | 'assign' | 'detach' | 'history'>('view')
const filter = ref('all'),
  follow = ref(true),
  ids = ref<string[]>([])
const blank = (family: Family = 'sql'): Template => ({
  id: '',
  family,
  name: '',
  version: 0,
  builtin: false,
  rules: empty(),
})
const draft = ref<Template>(blank())
const latest = computed(() =>
  catalog.value.templates.filter((v, i, vs) => vs.findIndex((w) => w.id === v.id) === i),
)
const shown = computed(() =>
  latest.value.filter((v) => filter.value === 'all' || filter.value === v.family),
)
const familyOptions = Object.entries(families).map(([value, label]) => ({ value, label }))
const versions = computed(() => catalog.value.templates.filter((v) => v.id === draft.value.id))
const linked = (v: Template) => catalog.value.applications.filter((a) => a.binding?.id === v.id)
const compatible = computed(() =>
  catalog.value.applications.filter((a) => a.family === draft.value.family),
)
const followers = computed(() =>
  draft.value.id ? linked(draft.value).filter((a) => a.binding?.follow) : [],
)
const targets = computed(() =>
  mode.value === 'publish'
    ? followers.value
    : compatible.value.filter((a) => ids.value.includes(a.id)),
)
const latestVersion = computed(() => versions.value[0]?.version === draft.value.version)
const item = (b?: Binding | null) =>
  catalog.value.templates.find((v) => v.id === b?.id && v.version === b.version)
function label(b?: Binding | null) {
  const v = item(b)
  return v
    ? title(v) + ' v' + v.version + ' · ' + t(b?.follow ? 'Following' : 'Pinned')
    : t('Independent rules')
}
function changes(a: App) {
  const prev = effective(a, item(a.binding))
  return differences(a.family, prev, mode.value === 'detach' ? prev : effective(a, draft.value))
}
function describe(v: Template) {
  const names = (keys: string[]) => keys.map((g) => t(groups[v.family][g][0])).join(', ')
  return (
    [
      v.rules.ai ? 'AI' : '',
      v.rules.approve.length ? t('Approval required') + ' · ' + names(v.rules.approve) : '',
      v.rules.deny.length ? t('Deny') + ' · ' + names(v.rules.deny) : '',
    ]
      .filter(Boolean)
      .join(' / ') || t('Within application scope')
  )
}
async function refresh() {
  const ws = slug.value
  if (!ws) return
  error.value = ''
  loading.value = true
  try {
    const data = await api.permissionTemplates(ws)
    if (ws === slug.value) catalog.value = data
  } catch (e) {
    error.value = describeApiError(e, t('Could not load templates.'))
  } finally {
    loading.value = false
  }
}
watch(
  slug,
  () => {
    open.value = false
    catalog.value = { templates: [], applications: [], history: [] }
    void refresh()
  },
  { immediate: true },
)
function show(v: Template, action: typeof mode.value = 'view', copy = false) {
  draft.value = JSON.parse(JSON.stringify(v))
  if (copy) {
    draft.value.id = ''
    draft.value.name = title(v) + ' ' + t('Copy')
    draft.value.version = 0
    draft.value.builtin = false
  }
  ids.value = []
  error.value = ''
  mode.value = action
  open.value = true
  preview.value = false
  follow.value = latestVersion.value
}
function toggle(a: App, checked: boolean) {
  ids.value = checked ? [...ids.value, a.id] : ids.value.filter((id) => id !== a.id)
}
function target(a: App) {
  return { id: a.id, config_version: a.config_version }
}
async function save() {
  if (!slug.value || busy.value) return
  const { id, version, name, family, rules } = draft.value
  const action = mode.value
  const selected = targets.value.map(target)
  const body =
    action === 'publish'
      ? { action, id: id || null, version, name, family, rules, followers: selected }
      : action === 'assign'
        ? { action, id, version, follow: follow.value, targets: selected }
        : { action, targets: selected }
  busy.value = true
  error.value = ''
  try {
    const result = await api.changePermissions(slug.value, body)
    filter.value = 'all'
    await refresh()
    const next = latest.value.find((v) => v.id === (result.id || id))
    if (next && !error.value) show(next)
    else open.value = false
  } catch (e) {
    error.value = describeApiError(e, t('Could not save permissions. Refresh and try again.'))
  } finally {
    busy.value = false
  }
}
const heading = computed(() =>
  t(
    preview.value
      ? 'Review changes'
      : mode.value === 'publish'
        ? draft.value.id
          ? 'Publish new version'
          : 'New template'
        : mode.value === 'assign'
          ? 'Link applications'
          : mode.value === 'detach'
            ? 'Detach applications'
            : mode.value === 'history'
              ? 'Binding history'
              : 'Permission template',
  ),
)
</script>
<template>
  <div class="page-container">
    <BasePageHeader
      :title="t('Permission templates')"
      :description="
        t(
          'Reuse operation rules across applications. Each application keeps its own resource limits.',
        )
      "
    >
      <template #actions>
        <BaseButton variant="secondary" @click="show(blank(), 'history')">{{
          t('Binding history')
        }}</BaseButton>
        <BaseButton
          :disabled="!slug || loading"
          @click="show(blank(filter === 'all' ? 'sql' : (filter as Family)), 'publish')"
          >{{ t('New template') }}</BaseButton
        >
      </template></BasePageHeader
    >
    <BaseFeedback v-if="error && !open" tone="danger">{{ error }}</BaseFeedback>
    <div class="mb-4 flex flex-wrap items-center gap-3">
      <div class="max-w-full w-64">
        <BaseSelect
          v-model="filter"
          :options="[{ value: 'all', label: t('All protocols') }, ...familyOptions]"
        />
      </div>
      <span class="text-sm text-muted">{{
        t('{count} linked applications', {
          count: catalog.applications.filter((a) => a.binding?.id).length,
        })
      }}</span>
      <BaseButton class="ml-auto" variant="ghost" :loading="loading" @click="refresh">{{
        t('Refresh')
      }}</BaseButton>
    </div>
    <div class="overflow-x-auto rounded-xl border border-line bg-surface-1">
      <table class="w-full text-left text-sm" :aria-label="t('Permission templates')">
        <thead class="bg-surface-2 text-xs text-muted">
          <tr>
            <th
              v-for="h in ['Template', 'Protocol', 'Restrictions', 'Applications', '']"
              :key="h"
              class="px-4 py-3 font-medium"
            >
              {{ t(h) }}
            </th>
          </tr>
        </thead>
        <tbody class="divide-y divide-line">
          <tr v-for="v in shown" :key="v.id" class="hover:bg-surface-2">
            <td class="px-4 py-3">
              <button class="text-left font-semibold hover:underline break-words" @click="show(v)">
                {{ title(v) }}
              </button>
              <div class="mt-1 text-xs text-muted">
                {{ t(v.builtin ? 'Built-in' : 'Custom') }} · v{{ v.version }}
              </div>
            </td>
            <td class="whitespace-nowrap px-4 py-3">{{ families[v.family] }}</td>
            <td class="max-w-xs px-4 py-3 text-xs text-muted">{{ describe(v) }}</td>
            <td class="px-4 py-3">
              <button class="text-left hover:underline" @click="show(v)">
                <span v-if="!linked(v).length" class="text-muted">—</span
                ><span
                  v-for="a in linked(v).slice(0, 2)"
                  :key="a.id"
                  class="block text-xs leading-5"
                  >{{ a.name }}</span
                ><span v-if="linked(v).length > 2">+{{ linked(v).length - 2 }}</span>
              </button>
            </td>
            <td class="px-3 py-3">
              <div class="flex justify-end gap-1">
                <BaseButton variant="ghost" size="sm" @click="show(v, 'publish', true)">{{
                  t('Copy')
                }}</BaseButton
                ><BaseButton variant="secondary" size="sm" @click="show(v, 'assign')">{{
                  t('Link')
                }}</BaseButton>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <BaseModal v-model="open" variant="drawer" size="2xl" :title="heading" :dismissible="!busy">
      <div class="space-y-5 text-sm">
        <BaseFeedback v-if="error" tone="danger">{{ error }}</BaseFeedback>
        <template v-if="mode === 'history'">
          <p v-if="!catalog.history.length">{{ t('No changes yet.') }}</p>
          <div
            v-for="h in catalog.history"
            :key="h.application_id + h.revision"
            class="space-y-1 border-b border-line pb-3"
          >
            <div class="text-xs text-muted">
              {{ formatDateTime(h.changed_at) }} · v{{ h.revision }}
            </div>
            <strong>{{
              catalog.applications.find((a) => a.id === h.application_id)?.name || h.application_id
            }}</strong>
            <div>{{ label(h.previous) }} → {{ label(h.binding) }}</div>
          </div>
        </template>
        <template v-else>
          <div v-if="mode !== 'publish' || preview">
            <h2 class="text-lg font-semibold break-all">
              {{ title(draft) }} · v{{ draft.version + (mode === 'publish' ? 1 : 0) }}
            </h2>
            <p class="text-muted">{{ families[draft.family] }} · {{ describe(draft) }}</p>
          </div>
          <template v-if="preview">
            <BaseFeedback v-if="targets.length" tone="warning">{{
              t(
                'Existing connections to the listed applications will close. Review each permission change before confirming.',
              )
            }}</BaseFeedback>
            <p v-if="mode === 'publish'">
              {{
                t('{count} pinned applications stay on their current version.', {
                  count: draft.id ? linked(draft).length - followers.length : 0,
                })
              }}
            </p>
            <div v-if="mode === 'publish' && versions[0]" class="space-y-1">
              <strong>{{ t('Template changes') }}</strong>
              <div
                v-for="c in differences(draft.family, versions[0].rules, draft.rules)"
                :key="c.text"
                :class="c.wider ? 'text-danger' : ''"
              >
                {{ c.text }}
              </div>
            </div>
            <p v-if="mode === 'assign'">
              {{ t(follow ? 'Follow latest version' : 'Pin this version') }}
            </p>
            <div v-for="a in targets" :key="a.id" class="space-y-2 border-t border-line pt-4">
              <strong>{{ a.name }}</strong>
              <p class="break-words text-xs text-muted">{{ scopeLabel(a.scope) }}</p>
              <div class="text-xs">
                {{ label(a.binding) }} →
                {{
                  mode === 'detach'
                    ? t('Independent rules')
                    : title(draft) + ' v' + (draft.version + (mode === 'publish' ? 1 : 0))
                }}
              </div>
              <div v-for="c in changes(a)" :key="c.text" :class="c.wider ? 'text-danger' : ''">
                {{ t(c.wider ? 'Expanded' : 'Restricted') }} · {{ c.text }}
              </div>
              <div v-if="!changes(a).length" class="text-muted">
                {{ t('No change to effective permissions.') }}
              </div>
            </div>
          </template>
          <template v-else-if="mode === 'publish' || mode === 'view'">
            <template v-if="mode === 'publish'">
              <BaseInput v-model="draft.name" :label="t('Template name')" maxlength="80" />
              <BaseSelect
                :model-value="draft.family"
                :disabled="!!draft.id"
                :options="familyOptions"
                :label="t('Protocol')"
                @update:model-value="draft = { ...blank($event as Family), name: draft.name }"
              />
            </template>
            <BaseSelect
              v-else-if="versions.length > 1"
              :label="t('Version history')"
              :model-value="String(draft.version)"
              :options="
                versions.map((v) => ({
                  value: String(v.version),
                  label: 'v' + v.version + ' · ' + v.name + ' · ' + formatDateTime(v.created_at!),
                }))
              "
              @update:model-value="show(versions.find((v) => v.version === Number($event))!)"
            />
            <RuleEditor v-model="draft.rules" :family="draft.family" :readonly="mode === 'view'" />
            <p class="text-xs text-muted">
              {{
                t(
                  'Allow applies only to operations already permitted by the application. Denials take precedence.',
                )
              }}
            </p>
            <template v-if="mode === 'view'">
              <h3 class="border-t border-line pt-4 font-semibold">
                {{ t('{count} linked applications', { count: linked(draft).length }) }}
              </h3>
              <div v-for="a in linked(draft)" :key="a.id">
                <div class="flex items-center justify-between gap-2">
                  <strong>{{ a.name }}</strong
                  ><BaseTag
                    >{{ t(a.binding?.follow ? 'Following' : 'Pinned') }} · v{{
                      a.binding?.version
                    }}</BaseTag
                  >
                </div>
                <p class="mt-1 break-words text-xs text-muted">{{ scopeLabel(a.scope) }}</p>
                <p class="mt-1 text-xs">
                  {{ describe({ ...draft, rules: effective(a, item(a.binding)) }) }}
                </p>
              </div>
            </template>
          </template>
          <template v-else>
            <BaseSwitch
              v-if="mode === 'assign'"
              v-model="follow"
              :disabled="!latestVersion"
              :label="t('Follow latest version')"
              :hint="t('Turn off to pin this version. Link again to upgrade.')"
            />
            <p>{{ t('Application limits always apply. Detaching keeps the current rules.') }}</p>
            <p v-if="!compatible.length">
              {{ t('No compatible applications. Enable gateway enforcement first.') }}
            </p>
            <div
              v-for="a in mode === 'detach' ? linked(draft) : compatible"
              :key="a.id"
              class="border-t border-line pt-4"
            >
              <BaseCheckbox
                :model-value="ids.includes(a.id)"
                :label="a.name"
                :hint="label(a.binding)"
                @update:model-value="toggle(a, $event)"
              />
              <p class="ml-7 mt-1 break-words text-xs text-muted">{{ scopeLabel(a.scope) }}</p>
            </div>
          </template>
        </template>
      </div>
      <template #footer>
        <div class="flex flex-wrap items-center justify-end gap-2">
          <template v-if="preview"
            ><BaseButton variant="secondary" :disabled="busy" @click="preview = false">{{
              t('Back')
            }}</BaseButton
            ><BaseButton :loading="busy" @click="save">{{
              t('Confirm changes')
            }}</BaseButton></template
          >
          <template v-else-if="mode === 'view'">
            <BaseButton variant="ghost" @click="show(draft, 'publish', true)">{{
              t('Copy')
            }}</BaseButton>
            <BaseButton
              v-if="!draft.builtin && latestVersion"
              variant="secondary"
              @click="show(draft, 'publish')"
              >{{ t('Edit') }}</BaseButton
            >
            <BaseButton
              v-if="linked(draft).length"
              variant="secondary"
              @click="show(draft, 'detach')"
              >{{ t('Detach') }}</BaseButton
            >
            <BaseButton @click="show(draft, 'assign')">{{ t('Link applications') }}</BaseButton>
          </template>
          <BaseButton
            v-else-if="mode !== 'history'"
            :disabled="mode === 'publish' ? !draft.name.trim() : !targets.length"
            @click="preview = true"
            >{{ t('Review changes') }}</BaseButton
          >
        </div>
      </template>
    </BaseModal>
  </div>
</template>
