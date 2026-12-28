<script setup lang="ts">
import { t } from '../../lib/i18n'
import BaseInput from '../../components/base/BaseInput.vue'
import BaseSegmented from '../../components/base/BaseSegmented.vue'
import BaseSwitch from '../../components/base/BaseSwitch.vue'
import type { SshDraft } from './profile'
import TotpFields from './TotpFields.vue'

defineProps<{ jumpServer: boolean; locked: boolean; workspace: string }>()
const draft = defineModel<SshDraft>({ required: true })
</script>
<template>
  <section class="grid min-w-0 gap-3 border-t border-line pt-4">
    <template v-if="jumpServer">
      <p v-if="draft.mode === 'inventory'" class="text-sm text-subtle-ink">
        {{
          t(
            locked
              ? 'Changing the server, host key, username, authentication method, login credential or TOTP settings revokes Agent access to all assets.'
              : 'Save the connection, then add assets or open your personal terminal. Agents can only use assets you authorize.',
          )
        }}
      </p>
      <template v-else-if="draft.mode === 'direct'">
        <div class="grid gap-3 sm:grid-cols-[2fr_1fr]">
          <BaseInput
            v-model="draft.assetId"
            :label="t('Asset UUID')"
            placeholder="4405ae64-2a21-43d6-89df-a13f35182bb9"
            required
            spellcheck="false"
            autocomplete="off"
          />
          <BaseInput
            v-model="draft.account"
            :label="t('Asset account')"
            required
            spellcheck="false"
            autocomplete="off"
          />
        </div>
        <p class="text-xs text-muted">
          {{
            t(
              'Agents can run commands on this asset without a PTY. The connection check verifies JumpServer login only.',
            )
          }}
        </p>
      </template>
      <p v-else class="text-xs text-muted">
        {{
          t(
            'Only you can open this terminal. Choose any asset allowed by your JumpServer account. Agents cannot access this menu.',
          )
        }}
      </p>
    </template>
    <BaseSegmented
      v-model="draft.policy"
      data-ssh-policy
      :label="t('SSH verification')"
      :options="[
        ...(!jumpServer ? [{ value: 'off', label: t('Off') }] : []),
        { value: 'if_requested', label: t('When requested') },
        { value: 'require_input', label: t('Require an answer') },
      ]"
    />
    <template v-if="draft.policy !== 'off'">
      <TotpFields
        v-if="jumpServer"
        v-model:mode="draft.totpMode"
        v-model:credential-id="draft.totpCredentialId"
        :workspace="workspace"
        :require-human="draft.policy === 'require_input'"
        ssh
      />
      <div class="grid items-end gap-3 sm:grid-cols-[10rem_1fr]">
        <BaseInput
          v-model="draft.seconds"
          type="number"
          :label="t('Timeout (seconds)')"
          min="15"
          max="300"
          required
        />
        <p class="text-xs text-muted">
          {{
            t(
              'Checks and new connections may each need a response. The SSH server must enforce MFA. Interactive applications cannot be shared.',
            )
          }}
        </p>
      </div>
    </template>
    <BaseSwitch
      v-if="!jumpServer || draft.mode !== 'menu'"
      v-model="draft.reuse"
      :label="t('Reuse SSH connection')"
      :hint="
        t(
          'Allow supported clients to run several commands over one authenticated connection in this tunnel.',
        )
      "
    />
  </section>
</template>
