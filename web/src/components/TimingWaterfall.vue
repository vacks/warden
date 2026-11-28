<script setup lang="ts">
import { computed } from 'vue'

import { useI18n } from '../lib/i18n'
import { formatDuration, formatTimeMs } from '../lib/format'

const props = defineProps<{
  timings?: Record<string, unknown> | null
  ttfbUs?: number | null
  durationUs?: number | null
  startedAt: string
  pending?: boolean
  failed?: boolean
  now?: number
}>()

const { t } = useI18n()

function micros(key: string): number | null {
  const value = props.timings?.[key]
  if (typeof value === 'number' && Number.isFinite(value)) return value
  return null
}

const phases = computed(() => {
  const started = Date.parse(props.startedAt)
  const elapsed = Number.isNaN(started) ? 0 : Math.max(0, (props.now || Date.now()) - started) * 1000
  const total = props.pending
    ? Math.max(elapsed, props.ttfbUs || 0, micros('upstream_start_us') || 0)
    : Math.max(props.durationUs || 0, props.ttfbUs || 0, elapsed)
  const marks: { at: number; key: string }[] = [{ at: 0, key: 'received' }]
  const rules = micros('rules_us')
  const upstream = micros('upstream_start_us')
  const requestBody = micros('request_body_done_us')
  const ttfb = props.ttfbUs ?? micros('ttfb_us')
  const done = props.pending ? total : props.durationUs ?? micros('duration_us') ?? total
  if (rules !== null) marks.push({ at: rules, key: 'rules' })
  if (upstream !== null) marks.push({ at: upstream, key: 'upstream_start' })
  if (requestBody !== null) marks.push({ at: requestBody, key: 'request_body' })
  if (ttfb !== null) marks.push({ at: ttfb, key: 'ttfb' })
  if (done > 0) marks.push({ at: done, key: props.pending ? 'current' : 'done' })
  const unique = marks
    .filter((mark) => mark.at >= 0)
    .sort((left, right) => left.at - right.at)
    .filter((mark, index, list) => index === 0 || mark.at !== list[index - 1].at)
  const segments: { label: string; from: number; to: number; ms: number; color: string }[] = []
  for (let index = 1; index < unique.length; index++) {
    const previous = unique[index - 1]
    const current = unique[index]
    const ms = current.at - previous.at
    if (ms <= 0) continue
    segments.push({
      label: labelFor(previous.key, current.key),
      from: previous.at,
      to: current.at,
      ms,
      color: colorFor(current.key),
    })
  }
  return { total: done > 0 ? done : total, segments, started }
})

function labelFor(from: string, to: string): string {
  if (to === 'rules') return t('live.phase.received')
  if (to === 'upstream_start') return t('live.phase.rules')
  if (to === 'request_body') return t('live.phase.requestBody')
  if (to === 'ttfb') return t('live.phase.upstream')
  if (to === 'done') {
    if (props.failed) return t('live.phase.failed')
    if (from === 'received') return t('live.phase.rules')
    return t('live.phase.responseBody')
  }
  if (to === 'current') return t('live.pending')
  return to
}

function colorFor(key: string): string {
  switch (key) {
    case 'rules':
      return 'var(--accent)'
    case 'upstream_start':
    case 'request_body':
      return 'var(--violet)'
    case 'ttfb':
      return 'var(--warning)'
    default:
      return 'var(--success)'
  }
}

const totalPercent = computed(() => Math.max(1, phases.value.total))
</script>

<template>
  <div v-if="phases.segments.length" class="space-y-4">
    <div class="rounded-xl border border-line bg-surface-2/40 p-4">
      <div class="mb-3 flex items-center justify-between">
        <span class="text-[11.5px] font-medium text-muted">{{ t('live.timeline') }}</span>
        <span class="font-mono text-[12px] text-text">{{ formatDuration(phases.total) }}</span>
      </div>
      <div class="flex h-7 w-full overflow-hidden rounded-lg bg-surface-2">
        <div
          v-for="(segment, index) in phases.segments"
          :key="`${segment.label}-${index}`"
          class="group relative h-full border-r border-white/15 last:border-0"
          :style="{ width: `${(segment.ms / totalPercent) * 100}%`, background: segment.color }"
          :title="`${segment.label}: ${formatDuration(segment.ms)}`"
        >
          <div class="absolute inset-0 bg-white/0 transition group-hover:bg-white/15"></div>
        </div>
      </div>
      <div class="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-[10.5px] text-muted">
        <span v-for="(segment, index) in phases.segments" :key="`legend-${index}`" class="flex items-center gap-1.5">
          <span class="h-2 w-2 rounded-sm" :style="{ background: segment.color }"></span>
          {{ segment.label }} · {{ formatDuration(segment.ms) }}
        </span>
      </div>
    </div>

    <div class="overflow-hidden rounded-xl border border-line">
      <table class="w-full text-left">
        <thead>
          <tr class="border-b border-line bg-surface-2/50 text-[10px] uppercase tracking-[0.08em] text-muted">
            <th class="px-3 py-2 font-medium">{{ t('live.timeline') }}</th>
            <th class="px-3 py-2 text-right font-medium">{{ t('live.duration') }}</th>
            <th class="px-3 py-2 text-right font-medium">{{ t('table.time') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(segment, index) in phases.segments" :key="`row-${index}`" class="border-b border-line/40 last:border-0">
            <td class="px-3 py-2 text-[11.5px] text-muted">
              <span class="mr-2 inline-block h-2 w-2 rounded-sm" :style="{ background: segment.color }"></span>
              {{ segment.label }}
            </td>
            <td class="px-3 py-2 text-right font-mono text-[11px] text-text">{{ formatDuration(segment.ms) }}</td>
            <td class="px-3 py-2 text-right font-mono text-[10.5px] text-muted">
              {{ phases.started ? formatTimeMs(new Date(phases.started + segment.to / 1000).toISOString()) : '—' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="pending" class="text-[10.5px] text-muted">{{ t('live.pendingHint') }}</p>
  </div>
  <div v-else class="rounded-xl border border-line bg-surface-2/30 p-4 text-[11.5px] text-muted">
    {{ t('live.timelineEmpty') }}
    <span v-if="!timings || !Object.keys(timings).length" class="mt-1 block text-[10.5px]">{{ t('live.timelineFallback') }}</span>
  </div>
</template>
