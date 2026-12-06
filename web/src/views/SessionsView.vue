<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Filter, RefreshCw, RotateCcw, Search } from '@lucide/vue'

import AppDialog from '../components/AppDialog.vue'
import DateTimeRangePicker from '../components/DateTimeRangePicker.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import SessionRowsTable from '../components/SessionRowsTable.vue'
import { ApiError, api, queryString, type ConnectionRow, type StreamRow } from '../lib/api'
import { toInclusiveIso, toIso, todayRange } from '../lib/date-range'
import { formatBytes, formatTime } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useRuleNames } from '../lib/rule-names'

const { t } = useI18n()
const ruleNames = useRuleNames()
const tab = ref<'connections' | 'streams'>('connections')
const rows = ref<ConnectionRow[]>([])
const activeRows = ref<ConnectionRow[]>([])
const streams = ref<StreamRow[]>([])
const selectedStream = ref<StreamRow | null>(null)
const matchedStreamRules = computed(() => {
  const ids = selectedStream.value?.rule_ids ?? []
  const known = ids.map((id) => ruleNames.value[id]).filter((name): name is string => Boolean(name))
  const missing = ids.length - known.length
  return missing > 0 ? [...known, t('live.ruleDeleted')] : known
})
const loading = ref(true)
const error = ref('')
const filters = ref({
  host: '',
  client_ip: '',
  server_ip: '',
  transport: '',
  ...todayRange(),
})
const appliedFilters = ref({ ...filters.value })
const todayPreset = ref(true)
const streamFilters = ref({
  host: '',
  client_ip: '',
  server_ip: '',
  status: '',
  protocol: '',
  ...todayRange(),
})
const appliedStreamFilters = ref({ ...streamFilters.value })
const streamTodayPreset = ref(true)
const streamStatusOptions = ['101', '200', '204', '206', '400', '401', '403', '404', '500', '502', '503']
const pageSize = ref(50)
const page = ref(1)
const olderCursor = ref<string | null>(null)
const newerCursor = ref<string | null>(null)
const pageCursor = ref<string | null>(null)
const hasNext = ref(false)
const hasPrev = computed(() => history.value.length > 0)
interface PageSnapshot {
  rows: ConnectionRow[]
  streams: StreamRow[]
  page: number
  pageCursor: string | null
  olderCursor: string | null
  newerCursor: string | null
  hasNext: boolean
}
const history = ref<PageSnapshot[]>([])
let requestSeq = 0

const filteredActiveRows = computed(() => {
  const filter = appliedFilters.value
  const host = filter.host.trim().toLowerCase()
  const clientIp = filter.client_ip.trim()
  const serverIp = filter.server_ip.trim()
  const since = filter.since ? new Date(toIso(filter.since)).getTime() : null
  const until = filter.until ? new Date(toInclusiveIso(filter.until)).getTime() : null
  return activeRows.value
    .filter((row) => {
      if (host && !(row.sni || '').toLowerCase().includes(host)) return false
      if (clientIp && !row.client_ip.includes(clientIp)) return false
      if (serverIp && !(row.server_ip || '').includes(serverIp)) return false
      if (filter.transport === 'tls' && !row.tls_version) return false
      if (filter.transport === 'tcp' && row.tls_version) return false
      const started = new Date(row.started_at).getTime()
      if (since !== null && started < since) return false
      if (until !== null && started > until) return false
      return true
    })
    .sort((a, b) => new Date(b.started_at).getTime() - new Date(a.started_at).getTime())
})
const activeCount = computed(() => filteredActiveRows.value.length)
const displayConnectionRows = computed(() => {
  if (page.value !== 1) return rows.value
  const persisted = new Set(rows.value.map((row) => row.id))
  return [...filteredActiveRows.value.filter((row) => !persisted.has(row.id)), ...rows.value]
})
const listKey = computed(() => [tab.value, page.value, pageCursor.value, pageSize.value, appliedFilters.value.host, appliedFilters.value.client_ip, appliedFilters.value.server_ip, appliedFilters.value.transport, appliedFilters.value.since, appliedFilters.value.until, appliedStreamFilters.value.host, appliedStreamFilters.value.client_ip, appliedStreamFilters.value.server_ip, appliedStreamFilters.value.status, appliedStreamFilters.value.protocol, appliedStreamFilters.value.since, appliedStreamFilters.value.until].join('|'))

function endpoint(ip?: string | null, port?: number | null) {
  if (!ip) return '—'
  return port ? `${ip}:${port}` : ip
}

interface CursorResponse<T> {
  items: T[]
  has_more_older: boolean
  older_cursor: string | null
  newer_cursor: string | null
}

async function load(mode: 'first' | 'refresh' | 'next' | 'prev' = 'first') {
  if (mode === 'prev') {
    requestSeq += 1
    loading.value = false
    const previous = history.value.pop()
    if (!previous) return
    rows.value = previous.rows
    streams.value = previous.streams
    page.value = previous.page
    pageCursor.value = previous.pageCursor
    olderCursor.value = previous.olderCursor
    newerCursor.value = previous.newerCursor
    hasNext.value = previous.hasNext
    return
  }
  const snapshot: PageSnapshot = {
    rows: rows.value,
    streams: streams.value,
    page: page.value,
    pageCursor: pageCursor.value,
    olderCursor: olderCursor.value,
    newerCursor: newerCursor.value,
    hasNext: hasNext.value,
  }
  if (tab.value === 'streams') {
    if (streamTodayPreset.value) {
      const range = todayRange()
      appliedStreamFilters.value.since = range.since
      appliedStreamFilters.value.until = range.until
    }
  } else if (todayPreset.value) {
    const range = todayRange()
    appliedFilters.value.since = range.since
    appliedFilters.value.until = range.until
  }
  const cursor = mode === 'next' ? olderCursor.value : mode === 'first' ? null : pageCursor.value
  const seq = ++requestSeq
  loading.value = true
  error.value = ''
  try {
    let response: CursorResponse<ConnectionRow | StreamRow>
    let streamItems: StreamRow[] | null = null
    let connectionItems: ConnectionRow[] | null = null
    if (tab.value === 'streams') {
      response = await api<CursorResponse<StreamRow>>(
        `/api/v1/streams${queryString({
          limit: pageSize.value,
          cursor: cursor || '',
          dir: 'older',
          host: appliedStreamFilters.value.host,
          client_ip: appliedStreamFilters.value.client_ip,
          server_ip: appliedStreamFilters.value.server_ip,
          status: appliedStreamFilters.value.status,
          protocol: appliedStreamFilters.value.protocol,
          since: toIso(appliedStreamFilters.value.since),
          until: toInclusiveIso(appliedStreamFilters.value.until),
        })}`,
      )
      streamItems = response.items as StreamRow[]
    } else {
      response = await api<CursorResponse<ConnectionRow>>(
        `/api/v1/connections${queryString({
          limit: pageSize.value,
          cursor: cursor || '',
          dir: 'older',
          host: appliedFilters.value.host,
          client_ip: appliedFilters.value.client_ip,
          server_ip: appliedFilters.value.server_ip,
          transport: appliedFilters.value.transport,
          since: toIso(appliedFilters.value.since),
          until: toInclusiveIso(appliedFilters.value.until),
        })}`,
      )
      connectionItems = response.items as ConnectionRow[]
    }
    if (seq !== requestSeq) return
    if (streamItems) streams.value = streamItems
    if (connectionItems) rows.value = connectionItems
    if (mode === 'next') history.value.push(snapshot)
    if (mode === 'first') {
      history.value = []
      page.value = 1
    } else if (mode === 'next') {
      page.value += 1
    }
    pageCursor.value = cursor
    olderCursor.value = response.older_cursor
    newerCursor.value = response.newer_cursor
    hasNext.value = response.has_more_older
  } catch (cause) {
    if (seq === requestSeq) {
      error.value = cause instanceof ApiError ? cause.message : t('common.error')
    }
  } finally {
    if (seq === requestSeq) loading.value = false
  }
}

async function loadActive() {
  if (tab.value !== 'connections' || document.hidden) return
  const previousIds = activeRows.value.map((row) => row.id)
  try {
    const response = await api<{ items: ConnectionRow[] }>('/api/v1/connections/active')
    const items = response.items ?? []
    activeRows.value = items
    if (previousIds.length) {
      const nextIds = new Set(items.map((row) => row.id))
      if (previousIds.some((id) => !nextIds.has(id)) && page.value === 1) {
        load('refresh')
      }
    }
  } catch {
    // Keep the previous snapshot on transient failures; the next poll retries.
  }
}

function switchTab(value: 'connections' | 'streams') {
  window.clearTimeout(searchTimer)
  window.clearTimeout(streamTimer)
  searchTimer = undefined
  streamTimer = undefined
  tab.value = value
  history.value = []
  page.value = 1
  pageCursor.value = null
  olderCursor.value = null
  newerCursor.value = null
  rows.value = []
  activeRows.value = []
  streams.value = []
  load('first')
  if (value === 'connections') loadActive()
}

let searchTimer: number | undefined
let streamTimer: number | undefined

function apply() {
  window.clearTimeout(searchTimer)
  searchTimer = undefined
  appliedFilters.value = {
    ...filters.value,
    host: filters.value.host.trim(),
    client_ip: filters.value.client_ip.trim(),
    server_ip: filters.value.server_ip.trim(),
  }
  load('first')
}

function queueSearch() {
  window.clearTimeout(searchTimer)
  searchTimer = window.setTimeout(apply, 300)
}

function onRangeChange(range: { since: string; until: string }) {
  filters.value.since = range.since
  filters.value.until = range.until
  const today = todayRange()
  todayPreset.value = range.since === today.since && range.until === today.until
  apply()
}

function clearFilters() {
  window.clearTimeout(searchTimer)
  searchTimer = undefined
  todayPreset.value = true
  filters.value = {
    host: '',
    client_ip: '',
    server_ip: '',
    transport: '',
    ...todayRange(),
  }
  appliedFilters.value = { ...filters.value }
  load('first')
}

function onTransportChange() {
  apply()
}

function applyStreamFilters() {
  window.clearTimeout(streamTimer)
  streamTimer = undefined
  appliedStreamFilters.value = {
    ...streamFilters.value,
    host: streamFilters.value.host.trim(),
    client_ip: streamFilters.value.client_ip.trim(),
    server_ip: streamFilters.value.server_ip.trim(),
  }
  load('first')
}

function queueStreamFilters() {
  window.clearTimeout(streamTimer)
  streamTimer = window.setTimeout(applyStreamFilters, 300)
}

function onStreamRangeChange(range: { since: string; until: string }) {
  streamFilters.value.since = range.since
  streamFilters.value.until = range.until
  const today = todayRange()
  streamTodayPreset.value = range.since === today.since && range.until === today.until
  applyStreamFilters()
}

function clearStreamFilters() {
  window.clearTimeout(streamTimer)
  streamTimer = undefined
  streamTodayPreset.value = true
  streamFilters.value = {
    host: '',
    client_ip: '',
    server_ip: '',
    status: '',
    protocol: '',
    ...todayRange(),
  }
  appliedStreamFilters.value = { ...streamFilters.value }
  load('first')
}

function changePageSize(value: number) {
  window.clearTimeout(searchTimer)
  window.clearTimeout(streamTimer)
  searchTimer = undefined
  streamTimer = undefined
  pageSize.value = value
  load('first')
}

let timer: number | undefined
let activeTimer: number | undefined
onMounted(() => {
  load('first')
  loadActive()
  timer = window.setInterval(() => {
    if (page.value === 1) load('refresh')
  }, 20_000)
  activeTimer = window.setInterval(loadActive, 3_000)
})
onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
  if (activeTimer) window.clearInterval(activeTimer)
  if (searchTimer) window.clearTimeout(searchTimer)
  if (streamTimer) window.clearTimeout(streamTimer)
  requestSeq += 1
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-1 rounded-xl bg-surface-2 p-1">
          <button type="button" class="tab-btn" :class="{ active: tab === 'connections' }" @click="switchTab('connections')">
            {{ t('sessions.title') }}
          </button>
          <button type="button" class="tab-btn" :class="{ active: tab === 'streams' }" @click="switchTab('streams')">
            {{ t('sessions.streamsTab') }}
          </button>
        </div>
        <span v-if="tab === 'connections'" class="pill border border-line bg-surface">
          <span class="pulse-dot"></span>
          {{ activeCount }} {{ t('status.active') }}
        </span>
        <button type="button" class="btn btn-ghost btn-sm ml-auto h-8 w-8 p-0" :disabled="loading" :title="t('common.refresh')" :aria-label="t('common.refresh')" @click="load('refresh')">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
        </button>
      </div>
    </section>

    <p v-if="error" class="error-banner flex shrink-0 items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load('refresh')">{{ t('common.retry') }}</button>
    </p>

    <template v-if="tab === 'connections'">
      <section class="card shrink-0 px-3 py-2.5">
        <div class="flex flex-wrap items-center gap-2 min-[1440px]:flex-nowrap">
          <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
          <label class="relative w-[200px] min-w-[160px] max-w-full shrink-0">
            <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
            <input v-model="filters.host" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('sessions.sni')" :aria-label="t('sessions.sni')" @input="queueSearch" @keydown.enter.prevent="apply" />
          </label>
          <input v-model="filters.client_ip" class="input filter-ip h-8 py-1 text-[11.5px]" :placeholder="t('traffic.filterClient')" :aria-label="t('traffic.filterClient')" @input="queueSearch" @keydown.enter.prevent="apply" />
          <input v-model="filters.server_ip" class="input filter-ip h-8 py-1 text-[11.5px]" :placeholder="t('sessions.filterUpstream')" :aria-label="t('sessions.filterUpstream')" @input="queueSearch" @keydown.enter.prevent="apply" />
          <select v-model="filters.transport" class="select h-8 w-[132px] py-0 text-[11.5px]" :aria-label="t('sessions.filterTransport')" @change="onTransportChange">
            <option value="">{{ t('sessions.allTransport') }}</option>
            <option value="tls">{{ t('sessions.transportTls') }}</option>
            <option value="tcp">{{ t('sessions.transportTcp') }}</option>
          </select>
          <DateTimeRangePicker :since="filters.since" :until="filters.until" @change="onRangeChange" />
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearFilters">
            <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
          </button>
        </div>
      </section>

      <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
        <SessionRowsTable mode="connections" :rows="displayConnectionRows" :loading="loading && !displayConnectionRows.length" :reset-key="listKey">
          <template #empty>
            <EmptyState :title="t('sessions.empty')" />
          </template>
        </SessionRowsTable>
        <div v-if="rows.length" class="shrink-0 px-4 pb-3">
          <PaginationBar
            :page="page"
            :count="rows.length"
            :has-prev="hasPrev"
            :has-next="hasNext"
            :page-size="pageSize"
            :loading="loading"
            @prev="load('prev')"
            @next="load('next')"
            @update:page-size="changePageSize"
          />
        </div>
      </section>
    </template>

    <template v-else>
      <section class="card shrink-0 px-3 py-2.5">
        <div class="flex flex-wrap items-center gap-2 min-[1440px]:flex-nowrap">
          <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
          <label class="relative w-[200px] min-w-[160px] max-w-full shrink-0">
            <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
            <input v-model="streamFilters.host" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('table.host')" :aria-label="t('table.host')" @input="queueStreamFilters" @keydown.enter.prevent="applyStreamFilters" />
          </label>
          <input v-model="streamFilters.client_ip" class="input filter-ip h-8 py-1 text-[11.5px]" :placeholder="t('traffic.filterClient')" :aria-label="t('traffic.filterClient')" @input="queueStreamFilters" @keydown.enter.prevent="applyStreamFilters" />
          <input v-model="streamFilters.server_ip" class="input filter-ip h-8 py-1 text-[11.5px]" :placeholder="t('sessions.filterUpstream')" :aria-label="t('sessions.filterUpstream')" @input="queueStreamFilters" @keydown.enter.prevent="applyStreamFilters" />
          <select v-model="streamFilters.protocol" class="select h-8 w-[132px] py-0 text-[11.5px]" :aria-label="t('sessions.filterProtocol')" @change="applyStreamFilters">
            <option value="">{{ t('sessions.allProtocol') }}</option>
            <option value="websocket">WebSocket</option>
            <option value="grpc">gRPC</option>
            <option value="sse">SSE</option>
          </select>
          <select v-model="streamFilters.status" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('table.status')" @change="applyStreamFilters">
            <option value="">{{ t('live.allStatus') }}</option>
            <option v-for="code in streamStatusOptions" :key="code" :value="code">{{ code }}</option>
          </select>
          <DateTimeRangePicker :since="streamFilters.since" :until="streamFilters.until" @change="onStreamRangeChange" />
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearStreamFilters">
            <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
          </button>
        </div>
      </section>

      <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <SessionRowsTable mode="streams" :rows="streams" :loading="loading && !streams.length" :reset-key="listKey" @select="selectedStream = $event">
        <template #empty>
          <EmptyState :title="t('common.empty')" :body="t('streams.emptyBody')" />
        </template>
      </SessionRowsTable>
      <div v-if="streams.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="page"
          :count="streams.length"
          :has-prev="hasPrev"
          :has-next="hasNext"
          :page-size="pageSize"
          :loading="loading"
          @prev="load('prev')"
          @next="load('next')"
          @update:page-size="changePageSize"
        />
      </div>
      </section>
    </template>

    <AppDialog
      :open="selectedStream !== null"
      :title="t('sessions.streamDetail')"
      :subtitle="selectedStream ? `${selectedStream.protocol.toUpperCase()} ${selectedStream.host || ''}${selectedStream.path || ''}` : ''"
      wide
      @close="selectedStream = null"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="selectedStream = null">{{ t('common.close') }}</button>
      </template>
      <div v-if="selectedStream" class="space-y-4 text-[12px]">
        <dl class="grid grid-cols-2 gap-3 sm:grid-cols-3">
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.protocol') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.protocol }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.client') }}</dt><dd class="mt-1 font-mono">{{ endpoint(selectedStream.client_ip, selectedStream.client_port) }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.server') }}</dt><dd class="mt-1 font-mono">{{ endpoint(selectedStream.server_ip, selectedStream.server_port) }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.mode') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.mode }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('table.status') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.status || '—' }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.grpcStatus') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.grpc_status || '—' }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.closeCode') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.close_code || '—' }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.truncated') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.truncated ? t('common.yes') : t('common.no') }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.bytesUp') }}</dt><dd class="mt-1 font-mono">{{ formatBytes(selectedStream.bytes_up) }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.bytesDown') }}</dt><dd class="mt-1 font-mono">{{ formatBytes(selectedStream.bytes_down) }}</dd></div>
          <div><dt class="text-[10px] uppercase text-muted">{{ t('sessions.messages') }}</dt><dd class="mt-1 font-mono">{{ selectedStream.messages_up }} ↑ / {{ selectedStream.messages_down }} ↓</dd></div>
          <div class="col-span-2 sm:col-span-3"><dt class="text-[10px] uppercase text-muted">{{ t('table.time') }}</dt><dd class="mt-1 font-mono">{{ formatTime(selectedStream.started_at, true) }} → {{ selectedStream.ended_at ? formatTime(selectedStream.ended_at, true) : '—' }}</dd></div>
        </dl>
        <p v-if="selectedStream.error" class="error-banner">{{ selectedStream.error }}</p>
        <div>
          <p class="text-[10px] uppercase text-muted">{{ t('sessions.ruleIds') }}</p>
          <pre class="code-block mt-1">{{ matchedStreamRules.join('\n') || '—' }}</pre>
        </div>
        <div>
          <p class="text-[10px] uppercase text-muted">{{ t('sessions.trailers') }}</p>
          <pre class="code-block mt-1">{{ selectedStream.trailers ? JSON.stringify(selectedStream.trailers, null, 2) : '—' }}</pre>
        </div>
      </div>
    </AppDialog>
  </div>
</template>
