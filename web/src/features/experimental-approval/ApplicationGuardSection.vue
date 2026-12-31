<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTag from '../../components/base/BaseTag.vue'
import { authState } from '../../lib/auth-session'
import { t } from '../../lib/i18n'
import EffectiveRulesSummary from './EffectiveRulesSummary.vue'
import {
  REDIS_READ_COMMANDS,
  defaultGuardPolicyForType,
  experimentalApprovalApi,
  familyForGuardPolicy,
  groupsForFamily,
  type EffectiveRules,
  type ExperimentalApprovalConfig,
  type PermissionTemplate,
} from './api'

const props = defineProps<{
  typeId: string
  databaseHint?: string
  workspaceSlug?: string
  applicationId?: string
  modelValue: ExperimentalApprovalConfig | null
}>()

const emit = defineEmits<{
  'update:modelValue': [value: ExperimentalApprovalConfig | null]
}>()

const templates = ref<PermissionTemplate[]>([])
const loadingCatalog = ref(false)
const catalogMessage = ref('')
const catalogError = ref('')

async function loadDatabaseCatalog() {
  if (!props.workspaceSlug || !props.applicationId) return
  if (
    local.value.policy?.kind !== 'mysql_query_only' &&
    local.value.policy?.kind !== 'postgres_query_only'
  ) {
    return
  }
  loadingCatalog.value = true
  catalogMessage.value = ''
  catalogError.value = ''
  try {
    const res = await experimentalApprovalApi.discoverCatalog(
      props.workspaceSlug,
      props.applicationId,
    )
    local.value.policy.database = res.database || local.value.policy.database
    if (res.tables.length) {
      local.value.policy.tables = res.tables
    }
    publishChange()
    catalogMessage.value = t('Loaded {count} tables from database.', { count: res.tables.length })
  } catch (e) {
    catalogError.value =
      e instanceof Error ? e.message : t('Failed to load database schema catalog.')
  } finally {
    loadingCatalog.value = false
  }
}

function ensureConfig(): ExperimentalApprovalConfig {
  const config = JSON.parse(
    JSON.stringify(props.modelValue ?? {}),
  ) as Partial<ExperimentalApprovalConfig>
  return {
    ...config,
    enabled: Boolean(config.enabled),
    policy: config.policy ?? defaultGuardPolicyForType(props.typeId, props.databaseHint),
    rules: { deny: [], approve: [], ai: false, ...config.rules },
    template_binding: config.template_binding ?? null,
  }
}

const local = ref<ExperimentalApprovalConfig>(ensureConfig())
const effective = ref<EffectiveRules | null>(null)
const effectiveError = ref('')
const restoring = ref(false)
const hasOverrides = computed(() =>
  Boolean(
    local.value.template_binding ||
    local.value.rules.ai ||
    local.value.rules.approve.length ||
    local.value.rules.deny.length,
  ),
)

function restoreInheritance() {
  local.value.template_binding = null
  local.value.rules = { deny: [], approve: [], ai: false }
  restoring.value = false
  publishChange()
}

watch(
  () =>
    [
      props.workspaceSlug,
      props.applicationId,
      authState.experimentalApprovalEnabled,
      local.value.enabled,
    ] as const,
  async ([slug, appId, available, enabled], _, onCleanup) => {
    effective.value = null
    effectiveError.value = ''
    restoring.value = false
    if (!available || !enabled || !appId || !slug) return
    if (authState.mode === 'local' && slug !== 'ws-' + authState.user?.id) return
    let active = true
    onCleanup(() => {
      active = false
    })
    try {
      const result = await experimentalApprovalApi.applicationRules(slug, appId)
      if (active) effective.value = result.effective
    } catch {
      if (active)
        effectiveError.value = t(
          'Could not load the saved rules. Reopen this application to retry.',
        )
    }
  },
  { immediate: true },
)

watch(
  () => [props.typeId, props.modelValue] as const,
  () => {
    const incoming = JSON.stringify(props.modelValue)
    const current = JSON.stringify(local.value)
    if (incoming !== current) {
      local.value = ensureConfig()
    }
  },
)

watch(
  () => props.databaseHint,
  (db) => {
    if (!db || !local.value.policy) return
    if (
      local.value.policy.kind === 'mysql_query_only' ||
      local.value.policy.kind === 'postgres_query_only'
    ) {
      local.value.policy.database = db
      publishChange()
    }
  },
)

function publishChange() {
  emit('update:modelValue', JSON.parse(JSON.stringify(local.value)) as ExperimentalApprovalConfig)
}

function toggleEnabled(val: boolean) {
  local.value.enabled = val
  if (val && !local.value.policy) {
    local.value.policy = defaultGuardPolicyForType(props.typeId, props.databaseHint)
  }
  publishChange()
}

const family = computed(() => familyForGuardPolicy(local.value.policy))
const groups = computed(() => groupsForFamily(family.value))
const matchingTemplates = computed(() =>
  templates.value.filter((tpl) => tpl.family === family.value),
)

const selectedTemplateKey = computed({
  get() {
    const b = local.value.template_binding
    return b ? `${b.template_id}@${b.version}` : ''
  },
  set(val: string) {
    if (!val) {
      // Unbinding preserves effective merged rules!
      if (local.value.template_binding) {
        const prev = templates.value.find(
          (tpl) =>
            tpl.id === local.value.template_binding?.template_id &&
            (local.value.template_binding.follow_latest ||
              tpl.version === local.value.template_binding.version),
        )
        if (prev) {
          const deny = new Set([...local.value.rules.deny, ...prev.rules.deny])
          const approve = new Set(
            [...local.value.rules.approve, ...prev.rules.approve].filter((g) => !deny.has(g)),
          )
          local.value.rules = {
            deny: [...deny],
            approve: [...approve],
            ai: local.value.rules.ai || prev.rules.ai,
          }
        }
      }
      local.value.template_binding = null
    } else {
      const [id, ver] = val.split('@')
      if (id && ver) {
        local.value.template_binding = {
          template_id: id,
          version: Number(ver),
          follow_latest: local.value.template_binding?.follow_latest ?? true,
        }
      }
    }
    publishChange()
  },
})

function splitCsv(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function addSqlTable() {
  if (
    local.value.policy?.kind === 'mysql_query_only' ||
    local.value.policy?.kind === 'postgres_query_only'
  ) {
    local.value.policy.tables.push({ name: '', columns: ['id'] })
    publishChange()
  }
}

function addHttpRoute() {
  if (local.value.policy?.kind === 'http_routes') {
    local.value.policy.routes.push({
      method: 'GET',
      path: '/v1/resource',
      query_fields: [],
      request_fields: [],
      response_fields: [],
    })
    publishChange()
  }
}

function toggleRedisCmd(cmd: string) {
  if (local.value.policy?.kind !== 'redis_query_only') return
  const set = new Set(local.value.policy.commands)
  if (set.has(cmd)) set.delete(cmd)
  else set.add(cmd)
  local.value.policy.commands = [...set]
  publishChange()
}

function toggleRuleGroup(kind: 'deny' | 'approve', group: string) {
  const deny = new Set(local.value.rules.deny)
  const approve = new Set(local.value.rules.approve)
  if (kind === 'deny') {
    if (deny.has(group)) deny.delete(group)
    else {
      deny.add(group)
      approve.delete(group)
    }
  } else {
    if (approve.has(group)) approve.delete(group)
    else {
      approve.add(group)
      deny.delete(group)
    }
  }
  local.value.rules.deny = [...deny]
  local.value.rules.approve = [...approve]
  publishChange()
}

onMounted(async () => {
  if (!authState.experimentalApprovalEnabled) return
  try {
    const res = await experimentalApprovalApi.listTemplates()
    templates.value = res.templates
  } catch {
    templates.value = []
  }
})
</script>

<template>
  <section
    data-testid="application-guard-section"
    class="grid gap-4 rounded-xl border border-line bg-surface-2/40 p-4"
  >
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div>
        <div class="flex items-center gap-2">
          <h3 class="text-sm font-semibold text-ink">
            {{ t('Operation guard & online approval') }}
          </h3>
          <BaseTag tone="neutral">Beta</BaseTag>
        </div>
        <p class="mt-0.5 text-xs text-muted">
          {{
            t(
              'Optional L7 allowlist, AI risk review, and 60s online approval. Uncheck at any time to return to standard transparent forwarding.',
            )
          }}
        </p>
      </div>
      <BaseSwitch
        data-testid="app-experimental-guard-toggle"
        :model-value="local.enabled"
        :label="t('Enable operation guard')"
        @update:model-value="toggleEnabled"
      />
    </div>

    <p
      v-if="local.enabled && !authState.experimentalApprovalEnabled"
      role="alert"
      class="rounded-lg border border-danger/30 bg-danger/10 p-3 text-xs text-danger"
    >
      {{
        t(
          'Global experimental operation guard is currently disabled in Platform Settings. Connections to this application are Fail-Closed until you uncheck this guard or an administrator re-enables the global Beta switch.',
        )
      }}
    </p>

    <div v-if="local.enabled && local.policy" class="grid gap-4 border-t border-line pt-4">
      <!-- SQL (MySQL / PostgreSQL) -->
      <template
        v-if="
          local.policy.kind === 'mysql_query_only' || local.policy.kind === 'postgres_query_only'
        "
      >
        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            :model-value="local.policy.database"
            :label="t('Guarded database name')"
            @update:model-value="
              (v) => {
                if (
                  local.policy?.kind === 'mysql_query_only' ||
                  local.policy?.kind === 'postgres_query_only'
                ) {
                  local.policy.database = String(v ?? '').trim()
                  publishChange()
                }
              }
            "
          />
          <BaseInput
            :model-value="String(local.policy.limits.rows)"
            type="number"
            min="1"
            max="1000"
            :label="t('Max rows per query')"
            @update:model-value="
              (v) => {
                if (
                  local.policy?.kind === 'mysql_query_only' ||
                  local.policy?.kind === 'postgres_query_only'
                ) {
                  local.policy.limits.rows = Math.max(1, Math.min(1000, Number(v) || 100))
                  publishChange()
                }
              }
            "
          />
        </div>
        <BaseSwitch
          :model-value="local.policy.allow_catalog"
          :label="t('Allow SHOW TABLES / DESCRIBE metadata queries')"
          @update:model-value="
            (v) => {
              if (
                local.policy?.kind === 'mysql_query_only' ||
                local.policy?.kind === 'postgres_query_only'
              ) {
                local.policy.allow_catalog = v
                publishChange()
              }
            }
          "
        />
        <div class="grid gap-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="text-xs font-semibold text-ink">{{ t('Allowed tables & columns') }}</span>
            <div class="flex items-center gap-2">
              <BaseButton
                v-if="workspaceSlug && applicationId"
                type="button"
                size="sm"
                variant="secondary"
                data-testid="load-sql-catalog-btn"
                :loading="loadingCatalog"
                @click="loadDatabaseCatalog"
              >
                {{ t('Load tables from database') }}
              </BaseButton>
              <BaseButton type="button" size="sm" variant="secondary" @click="addSqlTable">
                {{ t('Add table') }}
              </BaseButton>
            </div>
          </div>
          <p v-if="catalogMessage" class="text-xs text-accent">{{ catalogMessage }}</p>
          <p v-if="catalogError" role="alert" class="text-xs text-danger">{{ catalogError }}</p>
          <div
            v-for="(tbl, idx) in local.policy.tables"
            :key="idx"
            class="grid gap-2 rounded-lg border border-line bg-surface-1 p-3 sm:grid-cols-[1fr_1.6fr_auto]"
          >
            <BaseInput
              :model-value="tbl.name"
              :label="t('Table')"
              placeholder="orders"
              @update:model-value="
                (v) => {
                  tbl.name = String(v ?? '').trim()
                  publishChange()
                }
              "
            />
            <BaseInput
              :model-value="tbl.columns.join(', ')"
              :label="t('Allowed columns (comma-separated)')"
              placeholder="id, status, created_at"
              @update:model-value="
                (v) => {
                  tbl.columns = splitCsv(String(v ?? ''))
                  publishChange()
                }
              "
            />
            <BaseButton
              v-if="local.policy.tables.length > 1"
              type="button"
              size="sm"
              variant="ghost"
              class="self-end"
              @click="
                () => {
                  if (
                    local.policy?.kind === 'mysql_query_only' ||
                    local.policy?.kind === 'postgres_query_only'
                  ) {
                    local.policy.tables.splice(idx, 1)
                    publishChange()
                  }
                }
              "
            >
              {{ t('Remove') }}
            </BaseButton>
          </div>
        </div>
      </template>

      <!-- Redis -->
      <template v-else-if="local.policy.kind === 'redis_query_only'">
        <div class="grid gap-3 sm:grid-cols-2">
          <BaseInput
            :model-value="String(local.policy.database)"
            type="number"
            min="0"
            max="65535"
            :label="t('Redis database index')"
            @update:model-value="
              (v) => {
                if (local.policy?.kind === 'redis_query_only') {
                  local.policy.database = Math.max(0, Number(v) || 0)
                  publishChange()
                }
              }
            "
          />
          <BaseInput
            :model-value="local.policy.key_prefixes.join(', ')"
            :label="t('Allowed key prefixes (comma-separated)')"
            placeholder="app:, cache:"
            @update:model-value="
              (v) => {
                if (local.policy?.kind === 'redis_query_only') {
                  local.policy.key_prefixes = splitCsv(String(v ?? ''))
                  publishChange()
                }
              }
            "
          />
        </div>
        <div class="flex flex-wrap gap-1.5">
          <button
            v-for="cmd in REDIS_READ_COMMANDS"
            :key="cmd"
            type="button"
            class="rounded border px-2 py-1 font-mono text-xs transition"
            :class="
              local.policy.commands.includes(cmd)
                ? 'border-accent bg-accent-dim text-accent'
                : 'border-line bg-surface-1 text-muted'
            "
            @click="toggleRedisCmd(cmd)"
          >
            {{ cmd }}
          </button>
        </div>
      </template>

      <!-- HTTP -->
      <template v-else-if="local.policy.kind === 'http_routes'">
        <div class="flex items-center justify-between">
          <span class="text-xs font-semibold text-ink">{{
            t('Allowed HTTP routes & flat JSON fields')
          }}</span>
          <BaseButton type="button" size="sm" variant="secondary" @click="addHttpRoute">
            {{ t('Add route') }}
          </BaseButton>
        </div>
        <div
          v-for="(rt, idx) in local.policy.routes"
          :key="idx"
          class="grid gap-2 rounded-lg border border-line bg-surface-1 p-3"
        >
          <div class="grid gap-2 sm:grid-cols-[8rem_1fr_auto]">
            <BaseSelect
              :model-value="rt.method"
              :label="t('Method')"
              :options="
                ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => ({
                  value: m,
                  label: m,
                }))
              "
              @update:model-value="
                (v) => {
                  rt.method = String(v ?? 'GET')
                  publishChange()
                }
              "
            />
            <BaseInput
              :model-value="rt.path"
              :label="t('Route template')"
              placeholder="/v1/orders/{id}"
              @update:model-value="
                (v) => {
                  rt.path = String(v ?? '').trim()
                  publishChange()
                }
              "
            />
            <BaseButton
              v-if="local.policy.routes.length > 1"
              type="button"
              size="sm"
              variant="ghost"
              class="self-end"
              @click="
                () => {
                  if (local.policy?.kind === 'http_routes') {
                    local.policy.routes.splice(idx, 1)
                    publishChange()
                  }
                }
              "
            >
              {{ t('Remove') }}
            </BaseButton>
          </div>
          <div class="grid gap-2 sm:grid-cols-3">
            <BaseInput
              :model-value="rt.query_fields.join(', ')"
              :label="t('Query parameters')"
              placeholder="status, limit"
              @update:model-value="
                (v) => {
                  rt.query_fields = splitCsv(String(v ?? ''))
                  publishChange()
                }
              "
            />
            <BaseInput
              :model-value="rt.request_fields.join(', ')"
              :label="t('Request JSON fields')"
              placeholder="status, note"
              @update:model-value="
                (v) => {
                  rt.request_fields = splitCsv(String(v ?? ''))
                  publishChange()
                }
              "
            />
            <BaseInput
              :model-value="rt.response_fields.join(', ')"
              :label="t('Response JSON allowlist')"
              placeholder="id, status"
              @update:model-value="
                (v) => {
                  rt.response_fields = splitCsv(String(v ?? ''))
                  publishChange()
                }
              "
            />
          </div>
        </div>
      </template>

      <!-- SSH -->
      <template v-else-if="local.policy.kind === 'ssh_restricted'">
        <BaseSelect
          :model-value="local.policy.mode"
          :label="t('SSH guard mode')"
          :options="[
            { value: 'controlled', label: t('Controlled interactive shell') },
            { value: 'fixed', label: t('Fixed exec command allowlist') },
          ]"
          @update:model-value="
            (v) => {
              if (local.policy?.kind === 'ssh_restricted') {
                local.policy.mode = v === 'fixed' ? 'fixed' : 'controlled'
                if (local.policy.mode === 'controlled' && !local.policy.controlled) {
                  local.policy.controlled = {
                    template: 'diagnostic',
                    services: [],
                    allow_patterns: [],
                    deny: [],
                    approve: [],
                    ai: false,
                  }
                }
                local.rules = { deny: [], approve: [], ai: local.rules.ai }
                local.template_binding = null
                publishChange()
              }
            }
          "
        />
        <BaseInput
          v-if="local.policy.mode === 'fixed'"
          :model-value="local.policy.commands.join(', ')"
          :label="t('Allowed fixed commands (comma-separated)')"
          placeholder="uptime, df -h"
          @update:model-value="
            (v) => {
              if (local.policy?.kind === 'ssh_restricted') {
                local.policy.commands = splitCsv(String(v ?? ''))
                publishChange()
              }
            }
          "
        />
        <div v-else-if="local.policy.controlled" class="grid gap-3 sm:grid-cols-2">
          <BaseSelect
            :model-value="local.policy.controlled.template"
            :label="t('Shell preset')"
            :options="[
              { value: 'diagnostic', label: t('Read-only diagnostics') },
              { value: 'operations', label: t('Service operations (restart requires approval)') },
            ]"
            @update:model-value="
              (v) => {
                if (local.policy?.kind === 'ssh_restricted' && local.policy.controlled) {
                  local.policy.controlled.template =
                    v === 'operations' ? 'operations' : 'diagnostic'
                  publishChange()
                }
              }
            "
          />
          <BaseInput
            :model-value="local.policy.controlled.services.join(', ')"
            :label="t('Allowed systemd services (comma-separated)')"
            placeholder="orders.service, nginx.service"
            @update:model-value="
              (v) => {
                if (local.policy?.kind === 'ssh_restricted' && local.policy.controlled) {
                  local.policy.controlled.services = splitCsv(String(v ?? ''))
                  publishChange()
                }
              }
            "
          />
        </div>
      </template>

      <!-- Template Binding & Group Approval Overrides -->
      <div class="grid gap-3 border-t border-line pt-3">
        <p v-if="effectiveError" role="alert" class="text-xs text-warn">{{ effectiveError }}</p>
        <section
          v-else-if="effective"
          class="grid gap-2 rounded-lg border border-line bg-surface-1 p-3"
        >
          <h4 class="text-xs font-semibold">{{ t('Currently effective rules') }}</h4>
          <EffectiveRulesSummary :effective="effective" />
          <p class="text-xs text-muted">
            {{
              t(
                'These are the saved rules. Local changes can only add restrictions to inherited rules.',
              )
            }}
          </p>
          <div
            v-if="hasOverrides && effective.sources.some((s) => s.group_id)"
            class="flex flex-wrap items-center gap-2"
          >
            <template v-if="restoring">
              <p class="w-full text-xs text-warn">
                {{
                  t(
                    'Clear this application’s template and local rules on save? Folder rules and protocol limits will remain.',
                  )
                }}
              </p>
              <BaseButton size="sm" variant="secondary" @click="restoring = false">{{
                t('Cancel')
              }}</BaseButton>
              <BaseButton size="sm" data-confirm-inherit @click="restoreInheritance">{{
                t('Clear local rules')
              }}</BaseButton>
            </template>
            <BaseButton
              v-else
              size="sm"
              variant="secondary"
              data-inherit-app
              @click="restoring = true"
              >{{ t('Restore inheritance') }}</BaseButton
            >
          </div>
        </section>
        <BaseSelect
          v-model="selectedTemplateKey"
          :label="t('Permission template')"
          :options="[
            { value: '', label: t('No application template') },
            ...matchingTemplates.map((tpl) => ({
              value: `${tpl.id}@${tpl.version}`,
              label: `${tpl.name} · v${tpl.version}`,
            })),
          ]"
        />
        <div class="flex flex-wrap gap-2 text-xs">
          <div
            v-for="group in groups"
            :key="group"
            class="flex items-center gap-1.5 rounded border border-line bg-surface-1 px-2.5 py-1"
          >
            <span class="font-mono text-ink">{{ group }}</span>
            <button
              type="button"
              class="rounded px-1.5 py-0.5"
              :class="
                local.rules.approve.includes(group)
                  ? 'bg-accent-dim font-semibold text-accent'
                  : 'text-muted hover:text-ink'
              "
              @click="toggleRuleGroup('approve', group)"
            >
              {{ t('Approve') }}
            </button>
            <button
              type="button"
              class="rounded px-1.5 py-0.5"
              :class="
                local.rules.deny.includes(group)
                  ? 'bg-danger/15 font-semibold text-danger'
                  : 'text-muted hover:text-ink'
              "
              @click="toggleRuleGroup('deny', group)"
            >
              {{ t('Deny') }}
            </button>
          </div>
        </div>
        <BaseSwitch
          :model-value="local.rules.ai"
          :label="t('Enable AI risk review on this application')"
          @update:model-value="
            (v) => {
              local.rules.ai = v
              publishChange()
            }
          "
        />
      </div>
    </div>
  </section>
</template>
