<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: 'sm' | 'md' | 'lg' | 'xl'
    transparent?: boolean
  }>(),
  { size: 'md', transparent: false },
)
</script>

<template>
  <span
    :class="[
      transparent ? 'inline-grid shrink-0 place-items-center text-ink' : 'brand-slit-mark',
      size === 'sm' && (transparent ? 'h-5 w-6' : '!h-7 !w-7 !rounded-md'),
      size === 'md' && (transparent ? 'h-7 w-8' : ''),
      size === 'lg' && (transparent ? 'h-10 w-12' : '!h-11 !w-11 !rounded-xl'),
      size === 'xl' && (transparent ? 'h-12 w-14' : '!h-13 !w-13 !rounded-xl'),
    ]"
    aria-hidden="true"
  >
    <svg class="size-full" :viewBox="transparent ? '5.2 6.6 21.6 18.6' : '0 0 32 32'" fill="none">
      <path
        d="M6.2 8.2H11.4L14.7 18V24.2H11.6L6.2 8.2Z"
        :fill="transparent ? 'currentColor' : '#FAFAFA'"
      />
      <path
        d="M25.8 8.2H20.6L17.3 18V24.2H20.4L25.8 8.2Z"
        :fill="transparent ? 'currentColor' : '#FAFAFA'"
      />
      <path d="M16 7.6L18.15 11.1L16 14.6L13.85 11.1Z" fill="#3B82F6" />
    </svg>
  </span>
</template>
