<script setup lang="ts">
withDefaults(
  defineProps<{
    variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'monolith' | 'monolith-primary'
    size?: 'sm' | 'md'
    disabled?: boolean
    loading?: boolean
    type?: 'button' | 'submit'
  }>(),
  {
    variant: 'primary',
    size: 'md',
    disabled: false,
    loading: false,
    type: 'button',
  },
)
</script>

<template>
  <button
    :type="type"
    :disabled="disabled || loading"
    :aria-busy="loading || undefined"
    class="base-button inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg font-semibold disabled:cursor-not-allowed disabled:opacity-50"
    :class="[
      size === 'sm' ? 'min-h-8 px-3 py-1.5 text-xs' : 'min-h-9 px-3.5 py-2 text-sm',
      variant === 'primary' &&
        'bg-[var(--color-cta-bg)] text-[var(--color-cta-fg)] shadow-xs hover:bg-[var(--color-cta-hover)]',
      variant === 'secondary' &&
        'border border-line bg-surface-1 text-ink hover:border-[var(--color-line-strong)] hover:bg-surface-2',
      variant === 'ghost' && 'text-muted hover:bg-surface-2 hover:text-ink',
      variant === 'danger' && 'bg-danger/10 text-danger hover:bg-danger/20',
      variant === 'monolith-primary' && 'bg-[#fafafa] text-[#09090b] hover:bg-[#e4e4e7]',
      variant === 'monolith' &&
        'border border-[#3f3f46] bg-[#18181b] text-[#fafafa] hover:border-[#52525b] hover:bg-[#27272a]',
    ]"
  >
    <svg
      v-if="loading"
      class="h-3.5 w-3.5 animate-spin"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" />
      <path class="opacity-90" fill="currentColor" d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z" />
    </svg>
    <slot />
  </button>
</template>
