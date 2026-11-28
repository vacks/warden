<script setup lang="ts">
import type { TransactionRow } from '../lib/api'
import { formatBytes, formatDuration, formatTime } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { actionStyle, methodStyle, statusColor } from '../lib/ui'

defineProps<{
  rows: TransactionRow[]
}>()

const emit = defineEmits<{ select: [row: TransactionRow] }>()
const { t } = useI18n()

function rowKey(row: TransactionRow) {
  return `${row.ts}-${row.id}`
}

function actionLabel(row: TransactionRow) {
  const action = row.action || 'allow'
  const known = ['allow', 'block', 'rewrite', 'relay', 'reset', 'redirect']
  return known.includes(action) ? t(`action.${action}`) : action
}

function pathText(row: TransactionRow) {
  return `${row.path}${row.query ? `?${row.query}` : ''}`
}
</script>

<template>
  <div>
    <ul class="divide-y divide-line md:hidden">
      <li v-for="row in rows" :key="`m-${rowKey(row)}`" class="py-3 first:pt-0 last:pb-0">
        <button type="button" class="block w-full text-left" @click="emit('select', row)">
          <div class="flex items-center gap-2">
            <span
              class="inline-flex shrink-0 rounded-md px-2 py-1 text-[10px] font-semibold"
              :style="methodStyle(row.method)"
            >
              {{ row.method }}
            </span>
            <span class="min-w-0 flex-1 truncate text-[12px] font-medium text-text" :title="row.host">{{ row.host }}</span>
            <span
              class="inline-flex shrink-0 items-center gap-1 font-mono text-[11px]"
              :style="{ color: statusColor(row.status) }"
            >
              <span class="h-1.5 w-1.5 rounded-full" :style="{ background: statusColor(row.status) }"></span>
              {{ row.status ?? '—' }}
            </span>
          </div>
          <p class="mt-1 truncate font-mono text-[10px] text-muted" :title="pathText(row)">{{ pathText(row) }}</p>
          <div class="mt-2 flex items-center gap-2 text-[10px] text-muted">
            <span class="shrink-0 font-mono">{{ formatTime(row.ts) }}</span>
            <span class="pill shrink-0" :style="actionStyle(row.action)">{{ actionLabel(row) }}</span>
            <span class="ml-auto shrink-0 font-mono">
              {{ formatBytes(row.req_bytes + row.resp_bytes) }} · {{ formatDuration(row.duration_us) }}
            </span>
          </div>
        </button>
      </li>
    </ul>

    <div class="hidden scroll-thin overflow-x-auto md:block">
      <table class="w-full min-w-[760px] border-collapse text-left text-[12px]">
        <thead>
          <tr class="text-[10px] uppercase tracking-[0.08em] text-muted">
            <th class="pb-3 pl-1 pr-3 font-medium">{{ t('table.time') }}</th>
            <th class="pb-3 pr-3 font-medium">{{ t('table.method') }}</th>
            <th class="pb-3 pr-3 font-medium">{{ t('table.host') }}</th>
            <th class="pb-3 pr-3 font-medium">{{ t('table.status') }}</th>
            <th class="pb-3 pr-3 font-medium">{{ t('table.action') }}</th>
            <th class="pb-3 pr-3 text-right font-medium">{{ t('table.size') }}</th>
            <th class="pb-3 pr-1 text-right font-medium">{{ t('table.duration') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="row in rows"
            :key="rowKey(row)"
            class="table-row cursor-pointer"
            tabindex="0"
            @click="emit('select', row)"
            @keydown.enter="emit('select', row)"
          >
            <td class="py-3 pl-1 pr-3 font-mono text-[11px] text-muted">{{ formatTime(row.ts) }}</td>
            <td class="py-3 pr-3">
              <span class="inline-flex rounded-md px-2 py-1 text-[10px] font-semibold" :style="methodStyle(row.method)">
                {{ row.method }}
              </span>
            </td>
            <td class="py-3 pr-3">
              <div class="max-w-[260px] truncate font-medium text-text" :title="row.host">{{ row.host }}</div>
              <div class="mt-0.5 max-w-[320px] truncate font-mono text-[10px] text-muted" :title="pathText(row)">
                {{ pathText(row) }}
              </div>
            </td>
            <td class="py-3 pr-3">
              <span class="inline-flex items-center gap-1.5 font-mono text-[11px]">
                <span class="h-1.5 w-1.5 rounded-full" :style="{ background: statusColor(row.status) }"></span>
                {{ row.status ?? '—' }}
              </span>
            </td>
            <td class="py-3 pr-3">
              <span class="pill" :style="actionStyle(row.action)">{{ actionLabel(row) }}</span>
            </td>
            <td class="py-3 pr-3 text-right font-mono text-[11px] text-muted">
              {{ formatBytes(row.req_bytes + row.resp_bytes) }}
            </td>
            <td class="py-3 pr-1 text-right font-mono text-[11px] text-muted">
              {{ formatDuration(row.duration_us) }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
