<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Filter, RefreshCw, RotateCcw, Search } from '@lucide/vue'

import DateTimeRangePicker from '../components/DateTimeRangePicker.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import TrafficRowsTable from '../components/TrafficRowsTable.vue'
import TransactionDetailDrawer from '../components/TransactionDetailDrawer.vue'
import {
  ApiError,
  api,
  queryString,
  type TransactionRow,
} from '../lib/api'
import { toInclusiveIso, toIso, todayRange } from '../lib/date-range'
import { useI18n } from '../lib/i18n'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()

const rows = ref<TransactionRow[]>([])
const loading = ref(true)
const error = ref('')
const pageSize = ref(50)
const page = ref(1)
const olderCursor = ref<string | null>(null)
const newerCursor = ref<string | null>(null)
const pageCursor = ref<string | null>(null)
const hasNext = ref(false)
const hasPrev = computed(() => history.value.length > 0)
interface PageSnapshot {
  rows: TransactionRow[]
  page: number
  pageCursor: string | null
  olderCursor: string | null
  newerCursor: string | null
  hasNext: boolean
}
const history = ref<PageSnapshot[]>([])

const methodOptions = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT']
const statusOptions = [
  '100', '101', '200', '201', '202', '204', '206',
  '301', '302', '303', '304', '307', '308',
  '400', '401', '403', '404', '405', '408', '409', '410', '413', '418', '429', '451',
  '500', '501', '502', '503', '504',
]
const actionOptions = ['allow', 'block', 'reset', 'redirect', 'rewrite', 'relay', 'mock']

const filters = ref({
  q: '',
  client_ip: '',
  status: '',
  method: '',
  action: '',
  ...todayRange(),
})
const appliedFilters = ref({ ...filters.value })
const todayPreset = ref(true)
const listKey = computed(() => [page.value, pageCursor.value, pageSize.value, appliedFilters.value.q, appliedFilters.value.client_ip, appliedFilters.value.status, appliedFilters.value.method, appliedFilters.value.action, appliedFilters.value.since, appliedFilters.value.until].join('|'))
let requestSeq = 0

const detail = ref<TransactionRow | null>(null)
const detailOpen = ref(false)



async function load(mode: 'first' | 'refresh' | 'next' | 'prev' = 'first') {
  if (mode === 'prev') {
    requestSeq += 1
    loading.value = false
    const previous = history.value.pop()
    if (!previous) return
    rows.value = previous.rows
    page.value = previous.page
    pageCursor.value = previous.pageCursor
    olderCursor.value = previous.olderCursor
    newerCursor.value = previous.newerCursor
    hasNext.value = previous.hasNext
    return
  }
  const snapshot: PageSnapshot = {
    rows: rows.value,
    page: page.value,
    pageCursor: pageCursor.value,
    olderCursor: olderCursor.value,
    newerCursor: newerCursor.value,
    hasNext: hasNext.value,
  }
  if (todayPreset.value) {
    const range = todayRange()
    appliedFilters.value.since = range.since
    appliedFilters.value.until = range.until
  }
  const cursor = mode === 'next' ? olderCursor.value : mode === 'first' ? null : pageCursor.value
  const seq = ++requestSeq
  loading.value = true
  error.value = ''
  try {
    const response = await api<{
      items: TransactionRow[]
      has_more_older: boolean
      older_cursor: string | null
      newer_cursor: string | null
    }>(
      `/api/v1/traffic${queryString({
        limit: pageSize.value,
        cursor: cursor || '',
        dir: mode === 'next' ? 'older' : 'older',
        q: appliedFilters.value.q,
        client_ip: appliedFilters.value.client_ip,
        status: appliedFilters.value.status,
        method: appliedFilters.value.method,
        action: appliedFilters.value.action,
        since: toIso(appliedFilters.value.since),
        until: toInclusiveIso(appliedFilters.value.until),
      })}`,
    )
    if (seq !== requestSeq) return
    if (mode === 'next') history.value.push(snapshot)
    if (mode === 'first') {
      history.value = []
      page.value = 1
    } else if (mode === 'next') {
      page.value += 1
    }
    pageCursor.value = cursor
    rows.value = response.items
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

let filterTimer: number | undefined

function applyFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  appliedFilters.value = { ...filters.value }
  const currentQuery = typeof route.query.q === 'string' ? route.query.q : ''
  if (currentQuery !== appliedFilters.value.q) {
    const query = { ...route.query }
    if (appliedFilters.value.q) query.q = appliedFilters.value.q
    else delete query.q
    void router.replace({ query })
  }
  load()
}

function onRangeChange(range: { since: string; until: string }) {
  filters.value.since = range.since
  filters.value.until = range.until
  const today = todayRange()
  todayPreset.value = range.since === today.since && range.until === today.until
  applyFilters()
}

function queueFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(applyFilters, 300)
}

function clearFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  filters.value = {
    q: '',
    client_ip: '',
    status: '',
    method: '',
    action: '',
    ...todayRange(),
  }
  appliedFilters.value = { ...filters.value }
  todayPreset.value = true
  if (typeof route.query.q === 'string' && route.query.q) {
    const query = { ...route.query }
    delete query.q
    void router.replace({ query })
  }
  load()
}

function changePageSize(value: number) {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  pageSize.value = value
  load('first')
}

function openDetail(row: TransactionRow) {
  detail.value = row
  detailOpen.value = true
}

let timer: number | undefined

onMounted(() => {
  const q = route.query.q
  if (typeof q === 'string') {
    filters.value.q = q
    appliedFilters.value.q = q
  }
  load('first')
  timer = window.setInterval(() => {
    if (page.value === 1 && !detailOpen.value) load('refresh')
  }, 20_000)
})

watch(
  () => route.query.q,
  (value) => {
    const q = typeof value === 'string' ? value : ''
    if (q === appliedFilters.value.q) return
    filters.value.q = q
    appliedFilters.value.q = q
    load('first')
  },
)

onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
  if (filterTimer) window.clearTimeout(filterTimer)
  requestSeq += 1
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">

    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2 min-[1440px]:flex-nowrap">
        <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <label class="relative w-[200px] min-w-[160px] max-w-full shrink-0">
          <span class="sr-only">{{ t('traffic.filterSearch') }}</span>
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input
            v-model="filters.q"
            class="input h-8 w-full py-1 pl-8 text-[11.5px]"
            :placeholder="t('traffic.filterSearch')"
            @input="queueFilters"
            @keydown.enter.prevent="applyFilters"
          />
        </label>
        <input
          v-model="filters.client_ip"
          class="input filter-ip h-8 py-1 text-[11.5px]"
          :placeholder="t('traffic.filterClient')"
          :aria-label="t('traffic.filterClient')"
          @input="queueFilters"
          @keydown.enter.prevent="applyFilters"
        />
        <select v-model="filters.status" class="select h-8 w-[92px] py-0 text-[11.5px]" :aria-label="t('traffic.filterStatus')" @change="applyFilters">
          <option value="">{{ t('live.allStatus') }}</option>
          <option v-for="code in statusOptions" :key="code" :value="code">{{ code }}</option>
        </select>
        <select v-model="filters.method" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('traffic.filterMethod')" @change="applyFilters">
          <option value="">{{ t('live.allMethod') }}</option>
          <option v-for="method in methodOptions" :key="method" :value="method">{{ method }}</option>
        </select>
        <select v-model="filters.action" class="select h-8 w-[92px] py-0 text-[11.5px]" :aria-label="t('traffic.filterAction')" @change="applyFilters">
          <option value="">{{ t('live.allAction') }}</option>
          <option v-for="action in actionOptions" :key="action" :value="action">{{ t(`action.${action}`) }}</option>
        </select>
        <DateTimeRangePicker :since="filters.since" :until="filters.until" @change="onRangeChange" />
        <button
          type="button"
          class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0"
          :title="t('common.refresh')"
          :aria-label="t('common.refresh')"
          :disabled="loading"
          @click="load('refresh')"
        >
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0"
          :title="t('traffic.clear')"
          :aria-label="t('traffic.clear')"
          @click="clearFilters"
        >
          <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
        </button>
      </div>
    </section>

    <p v-if="error" class="error-banner flex shrink-0 items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load('refresh')">{{ t('common.retry') }}</button>
    </p>

    <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <TrafficRowsTable
        :rows="rows"
        :selected-id="detail?.id"
        :loading="loading && !rows.length"
        :reset-key="listKey"
        full-time
        @select="openDetail"
      >
        <template #empty>
          <EmptyState :title="t('traffic.emptyAudit')" />
        </template>
      </TrafficRowsTable>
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

    <TransactionDetailDrawer :open="detailOpen" :row="detail" @close="detailOpen = false" />
  </div>
</template>
