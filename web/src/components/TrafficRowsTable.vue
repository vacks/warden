<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import type { LiveState, TransactionRow } from '../lib/api'
import { formatBytes, formatDateTimeMs, formatDuration, formatTimeMs } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { actionStyle, methodStyle, statusColor } from '../lib/ui'

type Row = TransactionRow & { state?: LiveState }

const props = defineProps<{
  rows: Row[]
  selectedId?: string | null
  now?: number
  live?: boolean
  fullTime?: boolean
  loading?: boolean
  resetKey?: string | number
}>()

const emit = defineEmits<{ select: [row: Row] }>()
const { t } = useI18n()

const WIDE_ROW_HEIGHT = 38
const MOBILE_ROW_HEIGHT = 46
const OVERSCAN = 10
const scroller = ref<HTMLElement | null>(null)
const scrollTop = ref(0)
const viewHeight = ref(480)
const viewportWidth = ref(typeof window === 'undefined' ? 1440 : window.innerWidth)
let resizeObserver: ResizeObserver | null = null

const wide = computed(() => viewportWidth.value >= 1280)
const gridCols = computed(() =>
  wide.value
    ? props.fullTime ? '160px 54px 62px minmax(90px, .9fr) minmax(170px, 2fr) 104px 68px 62px 64px' : '88px 54px 66px minmax(100px, .9fr) minmax(180px, 2fr) 108px 70px 66px 70px'
    : props.fullTime ? '96px 46px minmax(100px, 1fr) 56px' : '88px 46px minmax(110px, 1fr) 56px',
)

const rowHeight = computed(() => (wide.value ? WIDE_ROW_HEIGHT : MOBILE_ROW_HEIGHT))
const totalHeight = computed(() => props.rows.length * rowHeight.value)
const start = computed(() => Math.max(0, Math.floor(scrollTop.value / rowHeight.value) - OVERSCAN))
const end = computed(() =>
  Math.min(
    props.rows.length,
    Math.ceil((scrollTop.value + viewHeight.value) / rowHeight.value) + OVERSCAN,
  ),
)
const visible = computed(() =>
  props.rows.slice(start.value, end.value).map((row, index) => ({
    row,
    index: start.value + index,
  })),
)

function onScroll() {
  scrollTop.value = scroller.value?.scrollTop || 0
}

function onResize() {
  viewportWidth.value = window.innerWidth
  viewHeight.value = scroller.value?.clientHeight || 480
}

onMounted(() => {
  onResize()
  window.addEventListener('resize', onResize)
  if (scroller.value) {
    resizeObserver = new ResizeObserver(() => {
      viewHeight.value = scroller.value?.clientHeight || 480
    })
    resizeObserver.observe(scroller.value)
  }
})

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  resizeObserver?.disconnect()
})

let previousFirstId = ''
watch(
  () => props.resetKey,
  () => {
    previousFirstId = ''
    if (scroller.value) {
      scroller.value.scrollTop = 0
      scrollTop.value = 0
    }
  },
  { flush: 'post' },
)
watch(
  () => props.rows[0]?.id,
  (id) => {
    if (!id) {
      previousFirstId = ''
      return
    }
    if (previousFirstId && id !== previousFirstId) {
      const added = props.rows.findIndex((row) => row.id === previousFirstId)
      if (added > 0 && (scroller.value?.scrollTop || 0) > 8) {
        scroller.value!.scrollTop += added * rowHeight.value
        scrollTop.value = scroller.value!.scrollTop
      }
    }
    previousFirstId = id
  },
  { flush: 'post' },
)

function scrollToTop() {
  scroller.value?.scrollTo({ top: 0, behavior: 'smooth' })
  scrollTop.value = 0
}

function isAtTop() {
  return (scroller.value?.scrollTop || 0) < 8
}

defineExpose({ scrollToTop, isAtTop })

function pending(row: Row) {
  return props.live === true && row.state !== undefined && row.state !== 'done' && row.state !== 'error'
}

function durationOf(row: Row) {
  if (pending(row)) {
    const started = Date.parse(row.ts)
    if (!Number.isNaN(started)) return Math.max(0, ((props.now || Date.now()) - started) * 1000)
  }
  return row.duration_us
}

function actionLabel(action?: string | null) {
  if (!action) return props.live ? t('live.pending') : '—'
  const known = ['allow', 'block', 'reset', 'redirect', 'rewrite', 'relay', 'mock']
  return known.includes(action) ? t(`action.${action}`) : action
}

function datePart(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (input: number) => String(input).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

function clockPart(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (input: number) => String(input).padStart(2, '0')
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function pathText(row: Row) {
  return `${row.path}${row.query ? `?${row.query}` : ''}`
}

function rowClass(row: Row) {
  return [
    props.selectedId === row.id ? 'bg-accent/[.06] shadow-[inset_2px_0_0_0_var(--accent)]' : '',
    pending(row) ? 'bg-accent/[.025]' : '',
  ].join(' ')
}
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
    <div
      class="grid shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted"
      :style="{ gridTemplateColumns: gridCols }"
    >
      <span>{{ t('table.time') }}</span>
      <span>{{ t('table.method') }}</span>
      <span v-if="wide">{{ t('table.status') }}</span>
      <span>{{ t('table.host') }}</span>
      <span v-if="wide">{{ t('live.filterPath') }}</span>
      <span v-if="wide">{{ t('live.client') }}</span>
      <span v-if="wide">{{ t('table.action') }}</span>
      <span v-if="wide" class="text-right">{{ t('live.size') }}</span>
      <span class="text-right">{{ t('live.duration') }}</span>
    </div>

    <div
      ref="scroller"
      class="scroll-thin relative min-h-0 flex-1 overflow-y-auto overflow-x-hidden"
      @scroll.passive="onScroll"
    >
      <div class="relative w-full" :style="{ height: `${totalHeight}px` }">
        <button
          v-for="{ row, index } in visible"
          :key="row.id"
          type="button"
          class="absolute left-0 top-0 grid w-full cursor-pointer items-center gap-2 border-b border-line/30 px-3 text-left transition-colors duration-100 hover:bg-surface-2/60"
          :style="{
            height: `${rowHeight}px`,
            transform: `translateY(${index * rowHeight}px)`,
            gridTemplateColumns: gridCols,
          }"
          :class="rowClass(row)"
          @click="emit('select', row)"
        >
          <span class="font-mono text-[10px] leading-tight tabular-nums text-muted" :title="formatDateTimeMs(row.ts)">
            <template v-if="fullTime && !wide">
              <span class="block">{{ datePart(row.ts) }}</span>
              <span class="block">{{ clockPart(row.ts) }}</span>
            </template>
            <template v-else>{{ fullTime ? formatDateTimeMs(row.ts) : formatTimeMs(row.ts) }}</template>
          </span>

          <span class="inline-flex w-fit rounded-md px-1.5 py-0.5 font-mono text-[10.5px] font-semibold" :style="methodStyle(row.method)">
            {{ row.method }}
          </span>

          <span v-if="wide" class="flex items-center gap-1.5">
            <span
              class="inline-flex min-w-[38px] items-center justify-center rounded-md px-1.5 py-0.5 font-mono text-[10.5px] font-semibold"
              :style="{
                color: pending(row) ? 'var(--accent-strong)' : statusColor(row.status),
                background: pending(row) ? 'var(--accent-soft)' : 'var(--surface-2)',
              }"
            >
              {{ pending(row) ? '···' : row.status || '—' }}
            </span>
            <span v-if="pending(row)" class="live-dot" :title="t('live.pending')"></span>
          </span>

          <span class="min-w-0">
            <span class="block truncate font-mono text-[11px] text-text" :title="row.host">{{ row.host }}</span>
            <span v-if="!wide" class="mt-0.5 flex items-center gap-1.5">
              <span class="truncate font-mono text-[9.5px] text-muted" :title="pathText(row)">{{ pathText(row) }}</span>
              <span
                v-if="!wide"
                class="shrink-0 font-mono text-[9.5px]"
                :style="{ color: pending(row) ? 'var(--accent-strong)' : statusColor(row.status) }"
              >{{ pending(row) ? '···' : row.status || '—' }}</span>
              <span v-if="!wide && pending(row)" class="live-dot"></span>
            </span>
          </span>

          <span v-if="wide" class="truncate font-mono text-[10.5px] text-muted" :title="pathText(row)">
            {{ pathText(row) }}
          </span>

          <span v-if="wide" class="truncate font-mono text-[10.5px] text-muted" :title="row.client_ip">{{ row.client_ip }}</span>

          <span v-if="wide">
            <span class="inline-flex rounded-md px-1.5 py-0.5 text-[10px] font-medium" :style="actionStyle(row.action)">
              {{ actionLabel(row.action) }}
            </span>
          </span>

          <span v-if="wide" class="text-right font-mono text-[10.5px] text-muted">
            {{ formatBytes(row.req_bytes + row.resp_bytes) }}
          </span>

          <span class="text-right font-mono text-[10.5px]" :class="pending(row) ? 'text-accent' : 'text-muted'">
            {{ formatDuration(durationOf(row)) }}
          </span>
        </button>
      </div>

      <div v-if="!rows.length && !loading" class="absolute inset-0 flex items-center justify-center p-6">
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

<style scoped>
.live-dot {
  display: inline-block;
  height: 6px;
  width: 6px;
  border-radius: 999px;
  background: var(--accent);
  box-shadow: 0 0 0 0 color-mix(in srgb, var(--accent) 38%, transparent);
  animation: live-breathe 1.5s ease-in-out infinite;
}

@keyframes live-breathe {
  0%,
  100% {
    opacity: 0.45;
    box-shadow: 0 0 0 0 color-mix(in srgb, var(--accent) 28%, transparent);
  }
  50% {
    opacity: 1;
    box-shadow: 0 0 0 4px color-mix(in srgb, var(--accent) 8%, transparent);
  }
}

@media (prefers-reduced-motion: reduce) {
  .live-dot {
    animation: none;
    opacity: 1;
  }
}
</style>
