<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import type { JumpAsset, JumpAssetInput } from '../../lib/api'
import { t } from '../../lib/i18n'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseTextarea from '../../components/base/BaseTextarea.vue'
import BaseModal from '../../components/base/BaseModal.vue'
import BaseButton from '../../components/base/BaseButton.vue'
import BaseFeedback from '../../components/base/BaseFeedback.vue'
import { assetHeader, parseAssets, validateAsset } from './jump-assets'
import JumpAssetLocation from './JumpAssetLocation.vue'

const props = defineProps<{
  action: 'create' | 'import' | 'move' | 'delete' | 'authorize' | 'revoke'
  selection: JumpAsset[]
  groups: string[]
  user: string
  busy: boolean
  error: string
}>()
const emit = defineEmits<{ cancel: []; submit: [assets: JumpAssetInput[], group: string] }>()
const form = useId()
const list = useId()
const draft = ref<JumpAssetInput>({ asset_id: '', account: '', name: '', address: '', group: '' })
const csv = ref('')
const invalid = ref('')
const reading = ref(false)
const template =
  'data:text/csv;charset=utf-8,' + encodeURIComponent('\uFEFF' + assetHeader + '\r\n')
const title = computed(() =>
  t(
    {
      create: 'Add asset',
      import: 'Import CSV',
      move: 'Move to group',
      delete: 'Delete assets',
      authorize: 'Allow Agent access',
      revoke: 'Revoke Agent access',
    }[props.action],
  ),
)
async function readFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  reading.value = true
  invalid.value = csv.value = ''
  try {
    if (file.size > 4 * 1024 * 1024) throw new Error()
    csv.value = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
  } catch {
    invalid.value = t('Choose a UTF-8 CSV file under 4 MB.')
  } finally {
    reading.value = false
    input.value = ''
  }
}
function submit() {
  if (props.busy || reading.value) return
  invalid.value = ''
  const group = draft.value.group.trim()
  try {
    let assets: JumpAssetInput[] = []
    if (props.action === 'create') {
      const input = {
        ...draft.value,
        asset_id: draft.value.asset_id.trim().toLowerCase(),
        group,
        name: draft.value.name.trim(),
        address: draft.value.address.trim(),
      }
      validateAsset(input, props.user)
      assets = [input]
    } else if (props.action === 'import') {
      assets = parseAssets(csv.value, props.user)
    }
    emit('submit', assets, group)
  } catch (cause) {
    invalid.value = (cause as Error).message
  }
}
</script>
<template>
  <BaseModal
    :model-value="true"
    :title="title"
    :dismissible="!busy"
    close-icon
    :size="action === 'import' ? '2xl' : 'lg'"
    @update:model-value="emit('cancel')"
  >
    <form :id="form" class="grid gap-4 text-sm" autocomplete="off" @submit.prevent="submit">
      <template v-if="action === 'create' || action === 'import'">
        <p class="text-muted">
          {{
            t(
              'JumpServer connects by UUID and account. The address is for display only. New assets start with Agent access off.',
            )
          }}
        </p>
        <p class="text-xs text-subtle-ink">
          {{
            t(
              'An existing UUID and account keep their permissions. Saving replaces their name, address and group.',
            )
          }}
        </p>
        <template v-if="action === 'create'">
          <BaseInput
            v-model="draft.asset_id"
            :label="t('Asset UUID')"
            required
            spellcheck="false"
            placeholder="4405ae64-2a21-43d6-89df-a13f35182bb9"
          />
          <BaseInput
            v-model="draft.account"
            :label="t('Asset account')"
            required
            spellcheck="false"
          />
          <div class="grid gap-3 sm:grid-cols-2">
            <BaseInput v-model="draft.name" :label="t('Asset name')" />
            <BaseInput v-model="draft.address" :label="t('Address')" />
          </div>
        </template>
        <template v-else>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <label
              class="cursor-pointer rounded-lg border border-line py-2 px-3 text-sm font-medium hover:bg-surface-2 focus-within:ring-2 focus-within:ring-accent"
            >
              {{ t('Choose CSV file') }}
              <input
                class="sr-only"
                type="file"
                accept=".csv,text/csv"
                :disabled="reading || busy"
                @change="readFile"
              />
            </label>
            <a
              class="text-accent hover:underline"
              :href="template"
              download="jumpserver-assets.csv"
              >{{ t('Download template') }}</a
            >
          </div>
          <BaseTextarea
            v-model="csv"
            :rows="8"
            :label="t('Paste CSV')"
            spellcheck="false"
            required
            :disabled="reading || busy"
            :placeholder="
              assetHeader + '\n4405ae64-2a21-43d6-89df-a13f35182bb9,deploy,web-01,10.0.1.12,Prod'
            "
            :hint="
              t(
                'Up to 1,000 rows. Use the template column order or include a header. Only asset_id and account are required.',
              )
            "
          />
        </template>
      </template>
      <template v-else>
        <p v-if="action === 'authorize'">
          {{
            t(
              'Allow Agents to run commands on the selected assets with these accounts? Check each UUID before granting access.',
            )
          }}
        </p>
        <p v-if="action === 'revoke'">
          {{
            t(
              'Revoke Agent access to the selected assets? You can still open your personal terminal.',
            )
          }}
        </p>
        <p v-if="action === 'delete'">
          {{
            t(
              'Delete these records and their Agent permissions from Veilway? The upstream assets stay in JumpServer.',
            )
          }}
        </p>
        <p class="font-semibold">{{ t('{count} selected', { count: selection.length }) }}</p>
        <ul
          class="max-h-56 divide-y divide-line overflow-y-auto rounded-lg border border-line text-xs [overflow-wrap:anywhere]"
        >
          <li v-for="asset in selection" :key="asset.id" class="px-3 py-2">
            <strong>{{ asset.name }}</strong> · {{ asset.account }}
            <JumpAssetLocation
              v-if="asset.synced || asset.org_name || asset.node_paths?.length"
              class="my-1"
              :asset="asset"
            />
            <div class="font-mono text-muted">{{ asset.asset_id }}</div>
          </li>
        </ul>
      </template>
      <template v-if="action === 'move' || action === 'create'">
        <BaseInput
          v-model="draft.group"
          :list="list"
          :label="t('Group')"
          :placeholder="t('Ungrouped')"
          :hint="
            t('Choose an existing group or enter a new name. Leave blank to remove the group.')
          "
        />
        <datalist :id="list"><option v-for="name in groups" :key="name" :value="name" /></datalist>
      </template>
      <BaseFeedback v-if="invalid || error" tone="danger" :diagnostic="invalid || error" />
    </form>
    <template #footer>
      <BaseButton variant="ghost" :disabled="busy" @click="emit('cancel')">{{
        t('Cancel')
      }}</BaseButton>
      <BaseButton
        type="submit"
        :form="form"
        :variant="action === 'delete' || action === 'revoke' ? 'danger' : 'primary'"
        :loading="busy"
        :disabled="reading"
        >{{ title }}</BaseButton
      >
    </template>
  </BaseModal>
</template>
