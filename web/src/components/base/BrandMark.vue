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
    <svg class="size-full" viewBox="0 0 32 32" fill="none">
      <path d="M6.2 8.2H11.4L14.7 18V24.2H11.6L6.2 8.2Z" fill="#FAFAFA" />
      <path d="M25.8 8.2H20.6L17.3 18V24.2H20.4L25.8 8.2Z" fill="#FAFAFA" />
      <path d="M16 7.6L18.15 11.1L16 14.6L13.85 11.1Z" fill="#3B82F6" />
    </svg>
  </span>
</template>
