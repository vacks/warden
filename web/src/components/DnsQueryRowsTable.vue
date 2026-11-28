<script setup lang="ts">
import { ref, watch } from 'vue'

import type { DnsQuery } from '../lib/api'
import { formatDateTimeMs } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { dnsActionStyle } from '../lib/ui'

const props = defineProps<{
  rows: DnsQuery[]
  loading?: boolean
  resetKey?: string | number
}>()

const { t } = useI18n()
const scroller = ref<HTMLElement | null>(null)

watch(
  () => props.resetKey,
  () => {
    if (scroller.value) scroller.value.scrollTop = 0
  },
  { flush: 'post' },
)

const qtypeNames: Record<number, string> = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT',
  28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY',
}

function qtypeLabel(value: number) {
  return qtypeNames[value] ?? String(value)
}

function actionLabel(action: string) {
  return t(`dns.action.${action}`)
}

function answersText(answers: unknown) {
  if (!Array.isArray(answers)) return answers ? String(answers) : '—'
  const values = answers.map((answer) => {
    if (typeof answer === 'string') return answer
    if (answer && typeof answer === 'object' && 'data' in answer) return String((answer as { data: unknown }).data)
    return JSON.stringify(answer)
  })
  return values.length ? values.join(', ') : '—'
}

function latency(value?: number | null) {
  return value ? `${(value / 1000).toFixed(1)} ms` : '—'
}
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
    <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: 150px 112px minmax(0, 1.2fr) minmax(0, 1.5fr) 68px 104px minmax(0, 0.8fr) 64px">
      <span>{{ t('table.time') }}</span>
      <span>{{ t('dns.qtype') }}</span>
      <span>{{ t('dns.qname') }}</span>
      <span>{{ t('dns.answers') }}</span>
      <span>{{ t('common.action') }}</span>
      <span>{{ t('traffic.client') }}</span>
      <span>{{ t('dns.upstream') }}</span>
      <span class="text-right">{{ t('dns.latency') }}</span>
    </div>
    <div class="grid shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:hidden" style="grid-template-columns: 96px 48px minmax(0, 1fr) 60px;">
      <span>{{ t('table.time') }}</span>
      <span>{{ t('dns.qtype') }}</span>
      <span>{{ t('dns.qname') }}</span>
      <span class="text-right">{{ t('dns.latency') }}</span>
    </div>

    <div ref="scroller" class="scroll-thin relative min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
      <div class="hidden items-center gap-2 border-b border-line/30 px-3 text-left xl:grid" style="grid-template-columns: 150px 112px minmax(0, 1.2fr) minmax(0, 1.5fr) 68px 104px minmax(0, 0.8fr) 64px;" v-for="row in rows" :key="row.id">
        <span class="truncate py-2 font-mono text-[10px] text-muted" :title="formatDateTimeMs(row.ts)">{{ formatDateTimeMs(row.ts) }}</span>
        <span><span class="pill bg-surface-2 font-mono text-muted">{{ qtypeLabel(row.qtype) }}</span></span>
        <span class="truncate py-2 font-mono text-[11px] text-text" :title="row.qname">{{ row.qname }}</span>
        <span class="truncate py-2 font-mono text-[10px] text-muted" :title="answersText(row.answers)">{{ answersText(row.answers) }}</span>
        <span><span class="pill" :style="dnsActionStyle(row.action)">{{ actionLabel(row.action) }}</span></span>
        <span class="truncate font-mono text-[10px] text-muted" :title="row.client_ip">{{ row.client_ip }}</span>
        <span class="truncate font-mono text-[10px] text-muted" :title="row.upstream || ''">{{ row.upstream || '—' }}</span>
        <span class="text-right font-mono text-[10px] text-muted">{{ latency(row.latency_us) }}</span>
      </div>

      <div class="grid items-center gap-2 border-b border-line/30 px-3 text-left xl:hidden" style="grid-template-columns: 96px 48px minmax(0, 1fr) 60px" v-for="row in rows" :key="`m-${row.id}`">
        <span class="font-mono text-[9.5px] leading-tight text-muted" :title="formatDateTimeMs(row.ts)">
          <span class="block">{{ formatDateTimeMs(row.ts).slice(0, 10) }}</span>
          <span class="block">{{ formatDateTimeMs(row.ts).slice(11, 19) }}</span>
        </span>
        <span><span class="pill bg-surface-2 font-mono text-[9.5px] text-muted">{{ qtypeLabel(row.qtype) }}</span></span>
        <span class="min-w-0">
          <span class="block truncate font-mono text-[10.5px] text-text" :title="row.qname">{{ row.qname }}</span>
          <span class="mt-0.5 flex items-center gap-1.5">
            <span class="pill shrink-0 text-[9px]" :style="dnsActionStyle(row.action)">{{ actionLabel(row.action) }}</span>
            <span class="truncate font-mono text-[9.5px] text-muted" :title="answersText(row.answers)">{{ answersText(row.answers) }}</span>
          </span>
        </span>
        <span class="text-right font-mono text-[9.5px] text-muted">{{ latency(row.latency_us) }}</span>
      </div>
      <div v-if="!rows.length && !loading" class="flex h-full items-center justify-center p-6">
        <slot name="empty" />
      </div>
      <div v-if="loading && !rows.length" class="absolute inset-0 flex items-center justify-center bg-surface/60">
        <div class="flex items-center gap-2 rounded-xl border border-line bg-surface px-4 py-2 text-[11px] text-muted">
          <span class="h-3.5 w-3.5 animate-spin rounded-full border-2 border-accent/30 border-t-accent"></span>
          {{ t('common.loading') }}
        </div>
      </div>
    </div>
  </div>
</template>
