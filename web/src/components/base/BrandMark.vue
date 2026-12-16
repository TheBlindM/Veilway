<script setup lang="ts">
withDefaults(defineProps<{ size?: 'sm' | 'md' | 'lg' }>(), { size: 'md' })
</script>

<template>
  <span
    class="brand-slit-mark"
    :class="{
      '!h-7 !w-7 !rounded-md': size === 'sm',
      '!h-11 !w-11 !rounded-xl': size === 'lg',
    }"
    aria-hidden="true"
  >
    <svg
      :width="size === 'lg' ? 24 : size === 'sm' ? 16 : 18"
      :height="size === 'lg' ? 24 : size === 'sm' ? 16 : 18"
      viewBox="0 0 24 24"
      fill="none"
    >
      <path d="M3 8.5H9.5M3 15.5H9.5" stroke="#FAFAFA" stroke-width="2" stroke-linecap="square" />
      <path
        d="M14.5 8.5H21M14.5 15.5H21"
        stroke="#FAFAFA"
        stroke-width="2"
        stroke-linecap="square"
      />
      <rect x="11" y="3.5" width="2" height="17" rx="1" fill="#10B981" />
    </svg>
  </span>
</template>
