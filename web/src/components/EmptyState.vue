<script setup lang="ts">
import { Inbox } from '@lucide/vue'

withDefaults(
  defineProps<{
    title: string
    body?: string
  }>(),
  { body: '' },
)
</script>

<template>
  <div class="flex flex-col items-center justify-center px-6 py-12 text-center">
    <span class="flex h-11 w-11 items-center justify-center rounded-2xl bg-surface-2 text-muted">
      <Inbox class="h-5 w-5" :stroke-width="1.6" />
    </span>
    <p class="mt-3 text-[13px] font-medium text-text">{{ title }}</p>
    <p v-if="body" class="mt-1 max-w-sm text-[11px] leading-5 text-muted">{{ body }}</p>
    <slot />
  </div>
</template>
