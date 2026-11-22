<script setup lang="ts">
import { ref } from 'vue'
import BaseButton from '../../src/components/base/BaseButton.vue'
import BaseInput from '../../src/components/base/BaseInput.vue'
import BaseTextarea from '../../src/components/base/BaseTextarea.vue'
import BaseModal from '../../src/components/base/BaseModal.vue'
import BasePopover from '../../src/components/base/BasePopover.vue'
import BaseSwitch from '../../src/components/base/BaseSwitch.vue'
import BaseCheckbox from '../../src/components/base/BaseCheckbox.vue'
import BaseSegmented from '../../src/components/base/BaseSegmented.vue'
import BaseColorPicker from '../../src/components/base/BaseColorPicker.vue'
import BasePagination from '../../src/components/base/BasePagination.vue'
import BaseSkeleton from '../../src/components/base/BaseSkeleton.vue'
import BaseTag from '../../src/components/base/BaseTag.vue'
const modal = ref(false)
const notification = ref(false)
const selected = ref(false)
const view = ref('first')
const color = ref('#087891')
const page = ref(1)
</script>
<template>
  <main class="mx-auto max-w-xl space-y-6 p-6">
    <h1 class="text-xl font-semibold">Component verification</h1>
    <BaseButton @click="modal = true">Open access dialog</BaseButton>
    <BaseModal v-model="modal" title="Access details" description="Review the selected workspace.">
      <BaseInput label="Workspace name" autofocus />
      <BaseTextarea label="Reason" class="mt-4" />
      <template #footer><BaseButton @click="modal = false">Done</BaseButton></template>
    </BaseModal>
    <div>
      <BasePopover label="Connection help"
        ><p class="mb-3 text-sm text-muted">Use a named connection.</p>
        <BaseButton variant="ghost" @click="notification = true"
          >Read connection guide</BaseButton
        ></BasePopover
      >
    </div>
    <BaseSwitch v-model="notification" label="Notifications" />
    <BaseCheckbox v-model="selected" label="Select workspace" />
    <BaseSegmented
      v-model="view"
      label="View"
      :options="[
        { value: 'first', label: 'First' },
        { value: 'second', label: 'Second' },
        { value: 'locked', label: 'Locked', disabled: true },
      ]"
    />
    <BaseColorPicker v-model="color" label="Accent" />
    <BasePagination v-model:page="page" :total="25" :page-size="20" />
    <BaseTag tone="success">Ready</BaseTag>
    <BaseSkeleton label="Loading workspace" />
  </main>
</template>
