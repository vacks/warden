<script setup lang="ts">
withDefaults(defineProps<{ size?: 'sm' | 'md' }>(), {
  size: 'md',
})
</script>

<template>
  <div
    class="flex shrink-0 items-center justify-center shadow-[0_10px_22px_-14px_var(--accent)]"
    :class="size === 'sm' ? 'h-8 w-8 rounded-lg' : 'h-9 w-9 rounded-xl'"
    style="background: linear-gradient(135deg, var(--accent), var(--teal))"
  >
    <svg viewBox="0 0 64 64" :class="size === 'sm' ? 'h-4 w-4' : 'h-5 w-5'" aria-hidden="true">
      <path d="M18 20c8 0 14 5 14 13v11c-8 0-14-5-14-13V20Z" fill="#ffffff" />
      <path d="M46 20c-8 0-14 5-14 13v11c8 0 14-5 14-13V20Z" fill="#ffffff" opacity=".72" />
    </svg>
  </div>
</template>
