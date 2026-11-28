<script setup lang="ts">
import { ChevronLeft, ChevronRight } from '@lucide/vue'

import { useI18n } from '../lib/i18n'

const props = defineProps<{
  page: number
  count: number
  hasPrev: boolean
  hasNext: boolean
  pageSize: number
  loading?: boolean
}>()

const emit = defineEmits<{
  prev: []
  next: []
  'update:pageSize': [value: number]
}>()

const { t } = useI18n()

function changePageSize(event: Event) {
  const value = Number((event.target as HTMLSelectElement).value)
  if (Number.isFinite(value) && value > 0) emit('update:pageSize', value)
}
</script>

<template>
  <div class="flex flex-col gap-3 sm:flex-row sm:items-center">
    <p class="text-[10px] text-muted">
      {{ t('page.summary', { page: props.page, count: props.count }) }}
    </p>
    <div class="flex flex-wrap items-center gap-2 sm:ml-auto">
      <label class="flex items-center gap-2 text-[10px] text-muted">
        <span>{{ t('page.size') }}</span>
        <select class="select h-8 w-[76px] py-0 text-[11px]" :value="pageSize" @change="changePageSize">
          <option :value="10">10</option>
          <option :value="20">20</option>
          <option :value="50">50</option>
          <option :value="100">100</option>
          <option :value="200">200</option>
        </select>
      </label>
      <button
        type="button"
        class="btn btn-ghost btn-sm"
        :disabled="!hasPrev || loading"
        @click="emit('prev')"
      >
        <ChevronLeft class="h-3.5 w-3.5" :stroke-width="1.8" />
        {{ t('page.prev') }}
      </button>
      <button
        type="button"
        class="btn btn-ghost btn-sm"
        :disabled="!hasNext || loading"
        @click="emit('next')"
      >
        {{ t('page.next') }}
        <ChevronRight class="h-3.5 w-3.5" :stroke-width="1.8" />
      </button>
    </div>
  </div>
</template>
