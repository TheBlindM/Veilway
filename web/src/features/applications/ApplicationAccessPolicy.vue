<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ApplicationDetail } from '../../lib/api'
import { t } from '../../lib/i18n'
import {
  acceptsBody,
  blankRoute,
  isSql,
  isReadOnly,
  policyName,
  queryLimits,
  redisCommands,
  routeMethods,
  sshExecOptions,
  shellGroups,
  type AccessDraft,
  type PolicyKind,
} from '../../lib/access-policy'
import type { PolicyImpact } from '../../lib/access-impact'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseCheckbox from '../../components/base/BaseCheckbox.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import BaseIcon from '../../components/base/BaseIcon.vue'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSelect from '../../components/base/BaseSelect.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import TemplateSelector from '../permissions/TemplateSelector.vue'
import SqlAccessRules from './SqlAccessRules.vue'

const policy = defineModel<AccessDraft>({ required: true })
const props = defineProps<{
  kind: PolicyKind
  slug: string
  saved?: Pick<ApplicationDetail, 'id' | 'config_version' | 'config'> | null
  database: string
  host: string
  port: number
  tls: boolean
  plainHttp: boolean
  jump: boolean
  locked: boolean
  confirmCommands: boolean
  impact?: PolicyImpact
}>()
const sql = ref<InstanceType<typeof SqlAccessRules>>()
defineExpose({ loadCatalog: () => sql.value?.loadCatalog() })
const transparentWarning = computed(() => {
  if (props.kind === 'http_routes')
    return 'Requests still follow the configured path, method and header limits. Individual routes and fields are not checked.'
  if (props.kind === 'ssh_restricted')
    return props.jump
      ? 'Agents can run arbitrary non-interactive commands on authorized JumpServer targets.'
      : 'Agents can run arbitrary commands and request a shell. Forwarding and file transfer follow the channel settings below.'
  if (props.kind === 'redis_query_only')
    return 'The gateway forwards Redis commands without checking keys or commands. The database account may allow writes or administration.'
  return 'The gateway forwards SQL without checking it. Agents can use all privileges of this database account, including writes and administration.'
})
function changeGroup(group: string, value: string) {
  const c = policy.value.controlled
  c.deny = c.deny.filter((g) => g !== group)
  c.approve = c.approve.filter((g) => g !== group)
  if (value === 'deny' || value === 'approve') c[value].push(group)
}
function templateChanged(value: string) {
  const c = policy.value.controlled
  if (value === 'custom' && !c.approve.includes('restart') && !c.deny.includes('restart'))
    changeGroup('restart', 'deny')
}
function selectCommand(command: string, checked: boolean) {
  const commands = policy.value.redis.commands
  policy.value.redis.commands = checked
    ? [...commands, command]
    : commands.filter((value) => value !== command)
}
</script>
<template>
  <div class="grid min-w-0 gap-4">
    <BaseFeedback v-if="policy.kind === 'unsupported'" tone="danger">
      {{ t('This console cannot edit the saved access policy. Update the console before saving.') }}
    </BaseFeedback>
    <template v-else>
      <BaseSegmented
        v-model="policy.kind"
        :label="t('Agent access')"
        :options="[
          { value: kind, label: t(policyName(kind)) },
          { value: 'transparent', label: t(policyName(kind, true)), disabled: locked },
        ]"
        @update:model-value="policy.confirmed = false"
      />
      <template v-if="policy.kind === 'transparent'">
        <BaseFeedback tone="warning">{{ t(transparentWarning) }}</BaseFeedback>
        <BaseCheckbox
          v-if="confirmCommands"
          v-model="policy.confirmed"
          :label="
            t(
              isSql(kind)
                ? 'I understand and allow unrestricted SQL.'
                : 'I understand and allow unrestricted commands.',
            )
          "
        />
      </template>
      <template v-else>
        <TemplateSelector
          v-model="policy"
          :slug="slug"
          :database="database"
          :jump="jump"
          :original="saved?.config?.permission_template"
        />
        <template v-if="isSql(policy.kind)">
          <p class="text-xs text-muted">
            {{
              t(
                'Only single-table reads of approved columns are allowed. Each decision is recorded, even when activity recording is off.',
              )
            }}
          </p>
          <SqlAccessRules
            ref="sql"
            v-model="policy"
            :slug="slug"
            :saved="saved"
            :database="database"
            :host="host"
            :port="port"
            :tls="tls"
          />
        </template>
        <template v-else-if="policy.kind === 'redis_query_only'">
          <BaseFeedback v-if="!tls" tone="warning">{{
            t('Turn on TLS in General for Redis read-only access.')
          }}</BaseFeedback>
          <BaseInput
            v-model="policy.redis.database"
            type="number"
            :label="t('Redis database')"
            :min="0"
            :max="65535"
            hint="0–65535"
          />
          <BaseTextarea
            v-model="policy.redis.prefixes"
            :label="t('Allowed key prefixes')"
            placeholder="orders:"
            :rows="3"
            spellcheck="false"
            autocapitalize="off"
            :hint="
              t(
                'One literal prefix per line. Every key in a command must match a listed prefix. Wildcards are not supported.',
              )
            "
          />
          <fieldset class="grid min-w-0 grid-cols-2 gap-2.5 sm:grid-cols-3">
            <legend class="field-label">{{ t('Allowed read commands') }}</legend>
            <BaseCheckbox
              v-for="command in redisCommands"
              :key="command"
              :model-value="policy.redis.commands.includes(command)"
              :label="command"
              @update:model-value="selectCommand(command, $event)"
            />
          </fieldset>
        </template>
        <template v-else-if="policy.kind === 'http_routes'">
          <BaseFeedback v-if="plainHttp" tone="warning">{{
            t(
              'HTTP sends requests and credentials to the upstream without encryption. Use HTTPS when available.',
            )
          }}</BaseFeedback>
          <p class="text-xs text-muted">
            {{
              t(
                'Match each method and path exactly. The base path and existing method limits still apply. Only Accept, Content-Type and gateway authentication are forwarded.',
              )
            }}
          </p>
          <div
            v-for="(route, index) in policy.routes"
            :key="index"
            class="grid min-w-0 gap-3 border-b border-line pb-4"
          >
            <div
              class="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-2 sm:grid-cols-[8rem_minmax(0,1fr)_auto]"
            >
              <BaseSelect
                v-model="route.method"
                class="max-sm:col-span-2"
                :label="t('Method')"
                :options="routeMethods.map((value) => ({ value, label: value }))"
              />
              <BaseInput
                v-model="route.path"
                :label="t('Exact path')"
                placeholder="/api/orders"
                maxlength="512"
                spellcheck="false"
                autocapitalize="off"
              />
              <BaseButton
                :aria-label="t('Remove route {index}', { index: index + 1 })"
                size="sm"
                variant="ghost"
                class="mb-1"
                @click="policy.routes.splice(index, 1)"
              >
                <BaseIcon name="trash" :size="15" />
              </BaseButton>
            </div>
            <BaseInput
              v-model="route.query"
              :label="t('Allowed query parameters')"
              placeholder="id, page"
              :hint="t('Separate names with commas. Leave blank to reject query parameters.')"
              spellcheck="false"
              autocapitalize="off"
            />
            <BaseInput
              v-if="acceptsBody(route.method)"
              v-model="route.body"
              :label="t('Allowed JSON fields')"
              placeholder="name, status"
              :hint="
                t(
                  'Flat JSON objects with scalar values only. Leave blank to reject request bodies.',
                )
              "
              spellcheck="false"
              autocapitalize="off"
            />
          </div>
          <BaseButton
            size="sm"
            variant="secondary"
            class="justify-self-start"
            :disabled="policy.routes.length >= 64"
            @click="policy.routes.push(blankRoute())"
          >
            <BaseIcon name="plus" :size="14" />{{ t('Add route') }}
          </BaseButton>
        </template>
        <template v-else-if="policy.kind === 'ssh_restricted'">
          <BaseSegmented
            v-model="policy.ssh.exec"
            :label="t('Remote commands')"
            :options="
              Object.entries(sshExecOptions)
                .filter(([key]) => !jump || ['fixed', 'controlled'].includes(key))
                .map(([value, label]) => ({
                  value,
                  label: t(label),
                  disabled: !!policy.binding && !['fixed', 'controlled'].includes(value),
                }))
            "
          />
          <template v-if="policy.ssh.exec === 'controlled'">
            <BaseSelect
              v-model="policy.controlled.template"
              :label="t('Shell template')"
              :options="[
                { value: 'diagnostic', label: t('Read-only diagnostics') },
                { value: 'operations', label: t('Safe operations') },
                { value: 'custom', label: t('Custom rules') },
              ]"
              @change="templateChanged"
            />
            <p class="text-xs leading-5 text-muted">
              {{
                t(
                  'Each submitted line runs separately. Only the commands below are available. Pipes, redirects, file transfers and forwarding are blocked.',
                )
              }}
            </p>
            <div class="divide-y divide-line border-y border-line">
              <div
                v-for="([name, examples], group) in shellGroups"
                :key="group"
                class="grid grid-cols-[1fr_auto] items-center gap-3 py-2.5"
              >
                <div class="min-w-0">
                  <div class="text-sm font-medium">{{ t(name) }}</div>
                  <code class="text-xs text-muted break-words">{{ examples }}</code>
                </div>
                <BaseSelect
                  compact
                  class="w-32"
                  :aria-label="t(name)"
                  :disabled="group === 'restart' && policy.controlled.template === 'diagnostic'"
                  :model-value="
                    policy.controlled.deny.includes(group) ||
                    (group === 'restart' && policy.controlled.template === 'diagnostic')
                      ? 'deny'
                      : group === 'restart' || policy.controlled.approve.includes(group)
                        ? 'approve'
                        : 'allow'
                  "
                  :options="[
                    { value: 'allow', label: t('Allow'), disabled: group === 'restart' },
                    { value: 'approve', label: t('Ask owner') },
                    { value: 'deny', label: t('Deny') },
                  ]"
                  @change="changeGroup(group, $event)"
                />
              </div>
            </div>
            <BaseTextarea
              v-model="policy.controlled.services"
              :label="t('Approved service units')"
              placeholder="billing-worker.service"
              :rows="2"
              :hint="
                t(
                  'One exact unit per line. Without a unit, service commands are blocked. Restarts always require approval.',
                )
              "
            />
            <BaseSwitch
              v-model="policy.controlled.ai"
              align="between"
              :label="t('AI risk review')"
            />
            <BaseFeedback v-if="policy.controlled.ai" tone="warning">{{
              t(
                'Only categories and counts go to the configured model. Medium risk or model failure requires approval. High risk is blocked.',
              )
            }}</BaseFeedback>
          </template>
          <template v-else-if="policy.ssh.exec === 'fixed'">
            <BaseTextarea
              v-model="policy.ssh.commands"
              :label="t('Approved commands')"
              :rows="4"
              :placeholder="'id\nuname -a'"
              spellcheck="false"
              autocapitalize="off"
              :hint="
                t(
                  'One complete command per line. Include exact arguments with single spaces. Standard input, shell, PTY, SFTP and forwarding are blocked.',
                )
              "
            />
            <BaseFeedback tone="warning">{{
              t(
                'Review each command and its arguments. A fixed command can still modify data or run other programs.',
              )
            }}</BaseFeedback>
            <p v-if="jump" class="text-xs text-muted">
              {{
                t('These commands apply to every authorized JumpServer target in this application.')
              }}
            </p>
          </template>
          <template v-else>
            <BaseSwitch v-model="policy.ssh.shell" align="between" :label="t('Allow a shell')" />
            <BaseSwitch
              v-if="policy.ssh.exec !== 'disabled' || policy.ssh.shell"
              v-model="policy.ssh.pty"
              align="between"
              :label="t('Allow PTY allocation')"
            />
            <BaseFeedback v-if="policy.ssh.exec === 'any' || policy.ssh.shell" tone="warning">{{
              t(
                'A shell or unrestricted commands give Agents all the capabilities of the remote account.',
              )
            }}</BaseFeedback>
            <BaseCheckbox
              v-if="confirmCommands"
              v-model="policy.confirmed"
              :label="t('I understand and allow unrestricted commands.')"
            />
            <p class="text-xs text-muted">
              {{ t('SFTP and forwarding are controlled separately below.') }}
            </p>
          </template>
        </template>
        <div v-if="isReadOnly(kind)" class="grid gap-3 sm:grid-cols-3">
          <BaseInput
            v-for="(spec, key) in queryLimits"
            :key="key"
            v-model="policy.limits[key]"
            type="number"
            :label="t(key === 'rows' && kind === 'redis_query_only' ? 'Maximum items' : spec.label)"
            :min="spec.min"
            :max="spec.max"
            :hint="spec.min + '–' + spec.max"
          />
        </div>
        <section
          v-if="impact && saved"
          class="grid gap-2 rounded-lg border border-line bg-surface-2 px-3 py-3 text-xs"
        >
          <h3 class="font-semibold" :class="impact.expanded ? 'text-warn' : 'text-ink'">
            {{
              t(
                impact.expanded
                  ? 'Broader access compared with v{version}'
                  : 'Changes from v{version}',
                { version: saved.config_version },
              )
            }}
          </h3>
          <ul class="grid gap-1.5 tabular-nums text-ink [overflow-wrap:anywhere]">
            <li v-for="detail in impact.details" :key="detail">{{ detail }}</li>
          </ul>
        </section>
        <p class="text-xs text-muted">
          {{
            t(
              'This policy applies to all shares. The gateway records operation decisions even when recording is off. After saving, this application cannot return to basic permissions.',
            )
          }}
        </p>
      </template>
    </template>
  </div>
</template>
