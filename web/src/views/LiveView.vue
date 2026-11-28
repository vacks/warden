<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { CirclePause, CirclePlay, Radio, RotateCw, Search, Trash2, Wifi, WifiOff } from '@lucide/vue'

import EmptyState from '../components/EmptyState.vue'
import TransactionDetailDrawer from '../components/TransactionDetailDrawer.vue'
import TrafficRowsTable from '../components/TrafficRowsTable.vue'
import type { LiveState, TransactionRow } from '../lib/api'
import { formatNumber } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useLive } from '../lib/live'

const { t } = useI18n()
const live = useLive()

const tableRef = ref<{ scrollToTop: () => void; isAtTop: () => boolean } | null>(null)
const selected = ref<(TransactionRow & { state?: LiveState }) | null>(null)
const detailOpen = ref(false)
const now = ref(Date.now())
let timer: number | undefined

const methodOptions = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT']
const statusOptions = ['2xx', '3xx', '4xx', '5xx', '200', '201', '204', '301', '302', '304', '400', '401', '403', '404', '429', '500', '502', '503', '504']
const actionOptions = ['allow', 'block', 'reset', 'redirect', 'rewrite', 'relay', 'mock']

const filters = ref({
  query: '',
  client: '',
  status: '',
  method: '',
  action: '',
  pending: false,
})

const filtered = computed(() => {
  const f = filters.value
  const query = f.query.trim().toLowerCase()
  const client = f.client.trim().toLowerCase()
  return live.rows.value.filter((row) => {
    if (query) {
      const target = `${row.host} ${row.path}${row.query ? `?${row.query}` : ''}`.toLowerCase()
      if (!target.includes(query)) return false
    }
    if (client && !row.client_ip.toLowerCase().includes(client)) return false
    if (f.method && row.method.toUpperCase() !== f.method) return false
    if (f.action && (row.action || '') !== f.action) return false
    if (f.status) {
      if (f.status.endsWith('xx')) {
        const prefix = Number(f.status[0])
        if (!row.status || Math.floor(row.status / 100) !== prefix) return false
      } else if (row.status !== Number(f.status)) {
        return false
      }
    }
    if (f.pending && (row.state === 'done' || row.state === 'error')) return false
    return true
  })
})

const hasActiveFilters = computed(() => {
  const f = filters.value
  return Boolean(f.query.trim() || f.client.trim() || f.status || f.method || f.action || f.pending)
})

const rowsPerSecond = computed(() => {
  const threshold = now.value - 1000
  let count = 0
  // rows are newest-first; stop at the first older row instead of scanning
  // the full 5000-row window every 500 ms.
  for (const row of live.rows.value) {
    if (Date.parse(row.ts) < threshold) break
    count += 1
  }
  return count
})

const paused = computed(() => live.paused.value)

function resetFilters() {
  filters.value = { query: '', client: '', status: '', method: '', action: '', pending: false }
}

function openRow(row: TransactionRow & { state?: LiveState }) {
  selected.value = row
  detailOpen.value = true
}

function jumpLatest() {
  tableRef.value?.scrollToTop()
  live.markSeen()
}

function togglePause() {
  if (paused.value) live.resume()
  else live.pause()
}

function clearList() {
  live.clear()
  selected.value = null
  detailOpen.value = false
  tableRef.value?.scrollToTop()
}

function reconnect() {
  live.reconnect()
}

watch(
  () => live.rows.value[0]?.id,
  () => {
    if (tableRef.value?.isAtTop()) live.markSeen()
  },
)

watch(
  () => {
    const id = selected.value?.id
    if (!id) return null
    return live.rows.value.find((row) => row.id === id) ?? null
  },
  (next) => {
    if (next && next !== selected.value) selected.value = next
  },
)

watch(
  () => live.newCount.value,
  () => {
    if (tableRef.value?.isAtTop()) live.markSeen()
  },
)

onMounted(() => {
  live.initialLoad()
  live.connect()
  timer = window.setInterval(() => {
    now.value = Date.now()
  }, 500)
})

onBeforeUnmount(() => {
  window.clearInterval(timer)
  live.disconnect()
  live.reset()
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-4 py-3">
      <div class="flex flex-col gap-3 sm:flex-row sm:items-center">
        <div class="flex min-w-0 flex-1 items-center gap-3">
          <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent-soft">
            <Radio class="h-4 w-4 text-accent-strong" :class="live.connected.value ? 'animate-pulse' : ''" :stroke-width="1.8" />
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h1 class="whitespace-nowrap text-[16px] font-semibold tracking-tight text-text">{{ t('live.title') }}</h1>
              <span
                class="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[10px] font-medium"
                :style="{
                  background: live.connected.value ? 'var(--teal-soft)' : 'var(--surface-2)',
                  color: live.connected.value ? 'var(--teal)' : 'var(--muted)',
                }"
              >
                <span class="h-1.5 w-1.5 rounded-full" :style="{ background: live.connected.value ? 'var(--teal)' : 'var(--muted)' }"></span>
                {{ live.connected.value ? t('live.badge') : live.connecting.value ? t('live.connecting') : t('live.disconnected') }}
              </span>
              <span v-if="paused" class="pill" style="background: var(--warning-soft); color: var(--warning)">{{ t('live.paused') }}</span>
            </div>
            <p class="mt-0.5 text-[10.5px] text-muted">
              {{ t('live.window', { count: formatNumber(live.rows.value.length), max: formatNumber(live.windowMax.value) }) }}
              · {{ t('live.sent') }} {{ formatNumber(live.sent.value) }}
              · {{ t('live.dropped') }} {{ formatNumber(live.dropped.value) }}
            </p>
          </div>
        </div>

        <div class="flex w-full flex-wrap items-center gap-2 sm:w-auto sm:justify-end">
          <button v-if="live.newCount.value > 0" type="button" class="btn btn-primary btn-sm" @click="jumpLatest">
            {{ t('live.newCount', { count: live.newCount.value }) }}
          </button>
          <button type="button" class="btn btn-ghost btn-sm" @click="togglePause">
            <component :is="paused ? CirclePlay : CirclePause" class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ paused ? t('live.resume') : t('live.pause') }}
          </button>
          <button type="button" class="btn btn-ghost btn-sm" :disabled="!live.rows.value.length" @click="clearList">
            <Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ t('live.clear') }}
          </button>
          <button type="button" class="btn btn-ghost btn-sm" @click="reconnect">
            <RotateCw class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ t('live.reconnect') }}
          </button>
        </div>
      </div>
    </section>

    <section class="card shrink-0 px-3 py-2.5">
      <div class="grid grid-cols-2 gap-2 lg:flex lg:flex-wrap lg:items-center">
        <label class="relative col-span-2 min-w-[150px] lg:flex-1">
          <span class="sr-only">{{ t('live.filterSearch') }}</span>
          <span class="input flex h-8 items-center gap-2">
            <Search class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
            <input v-model="filters.query" class="min-w-0 flex-1 bg-transparent outline-none" :placeholder="t('live.filterSearch')" />
          </span>
        </label>
        <input v-model="filters.client" class="input filter-ip text-[11.5px]" :placeholder="t('live.filterClient')" />
        <select v-model="filters.status" class="select w-full text-[11.5px] lg:w-[120px]">
          <option value="">{{ t('live.allStatus') }}</option>
          <option v-for="status in statusOptions" :key="status" :value="status">{{ status }}</option>
        </select>
        <select v-model="filters.method" class="select w-full text-[11.5px] lg:w-[112px]">
          <option value="">{{ t('live.allMethod') }}</option>
          <option v-for="method in methodOptions" :key="method" :value="method">{{ method }}</option>
        </select>
        <select v-model="filters.action" class="select w-full text-[11.5px] lg:w-[118px]">
          <option value="">{{ t('live.allAction') }}</option>
          <option v-for="action in actionOptions" :key="action" :value="action">{{ t(`action.${action}`) }}</option>
        </select>
        <button
          type="button"
          class="btn btn-sm w-full justify-center lg:w-auto"
          :class="filters.pending ? 'border-accent/40 bg-accent-soft text-accent-strong' : 'btn-ghost'"
          @click="filters.pending = !filters.pending"
        >
          {{ t('live.onlyPending') }}
        </button>
        <button type="button" class="btn btn-ghost btn-sm w-full justify-center lg:w-auto" @click="resetFilters">{{ t('live.reset') }}</button>
      </div>
    </section>

    <p v-if="live.lastError.value && !live.connected.value" class="shrink-0 rounded-xl border border-warning/25 bg-warning-soft/40 px-3 py-2 text-[11px] text-warning">
      {{ t('live.connectionLost') }}
    </p>

    <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <TrafficRowsTable
        ref="tableRef"
        :rows="filtered"
        :selected-id="selected?.id"
        :now="now"
        live
        @select="openRow"
      >
        <template #empty>
          <EmptyState
            :title="hasActiveFilters ? t('live.noMatchTitle') : t('live.emptyTitle')"
            :body="hasActiveFilters ? t('live.noMatchBody') : t('live.emptyBody')"
          >
            <button v-if="hasActiveFilters" type="button" class="btn btn-primary btn-sm mt-3" @click="resetFilters">
              {{ t('live.reset') }}
            </button>
          </EmptyState>
        </template>
      </TrafficRowsTable>

      <div class="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-t border-line bg-surface-2/30 px-4 py-2 text-[10.5px] text-muted">
        <span class="flex items-center gap-1.5">
          <component :is="live.connected.value ? Wifi : WifiOff" class="h-3 w-3" :style="{ color: live.connected.value ? 'var(--teal)' : 'var(--danger)' }" />
          {{ live.connected.value ? t('live.connected') : t('live.disconnected') }}
        </span>
        <span>RPS <b class="font-mono text-text">{{ rowsPerSecond }}</b></span>
        <span>{{ t('live.active') }} <b class="font-mono text-text">{{ live.active.value }}</b></span>
        <span>{{ t('live.sent') }} <b class="font-mono text-text">{{ formatNumber(live.sent.value) }}</b></span>
        <span>{{ t('live.dropped') }} <b class="font-mono text-text">{{ formatNumber(live.dropped.value) }}</b></span>
        <span class="ml-auto">{{ t('live.windowHint', { max: formatNumber(live.windowMax.value) }) }}</span>
      </div>
    </section>

    <TransactionDetailDrawer :open="detailOpen" :row="selected" @close="detailOpen = false" />
  </div>
</template>
