<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Filter, RefreshCw, RotateCcw, Search } from '@lucide/vue'

import DateTimeRangePicker from '../components/DateTimeRangePicker.vue'
import DnsQueryRowsTable from '../components/DnsQueryRowsTable.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import { ApiError, api, queryString, type DnsQuery } from '../lib/api'
import { toInclusiveIso, toIso, todayRange } from '../lib/date-range'
import { useI18n } from '../lib/i18n'

const { t } = useI18n()
const queries = ref<DnsQuery[]>([])
const loading = ref(true)
const error = ref('')
const filters = ref({
  qname: '',
  action: '',
  qtype: '',
  client_ip: '',
  ...todayRange(),
})
const appliedFilters = ref({ ...filters.value })
const todayPreset = ref(true)
let requestSeq = 0
const pageSize = ref(50)
const page = ref(1)
const olderCursor = ref<string | null>(null)
const newerCursor = ref<string | null>(null)
const pageCursor = ref<string | null>(null)
const hasNext = ref(false)
const hasPrev = computed(() => history.value.length > 0)
const listKey = computed(() => [page.value, pageCursor.value, pageSize.value, appliedFilters.value.qname, appliedFilters.value.action, appliedFilters.value.qtype, appliedFilters.value.client_ip, appliedFilters.value.since, appliedFilters.value.until].join('|'))
interface PageSnapshot {
  queries: DnsQuery[]
  page: number
  pageCursor: string | null
  olderCursor: string | null
  newerCursor: string | null
  hasNext: boolean
}
const history = ref<PageSnapshot[]>([])

const dnsActions = ['proxy', 'direct', 'block', 'redirect', 'forward', 'fail']
const dnsQtypeFilter = [1, 28, 65, 5, 16, 15, 33, 255]
const qtypeNames: Record<number, string> = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT',
  28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY',
}

function qtypeLabel(value: number) {
  return qtypeNames[value] ?? String(value)
}

function dnsActionLabel(action: string) {
  return t(`dns.action.${action}`)
}

async function load(mode: 'first' | 'refresh' | 'next' | 'prev' = 'first') {
  if (mode === 'prev') {
    requestSeq += 1
    loading.value = false
    const previous = history.value.pop()
    if (!previous) return
    queries.value = previous.queries
    page.value = previous.page
    pageCursor.value = previous.pageCursor
    olderCursor.value = previous.olderCursor
    newerCursor.value = previous.newerCursor
    hasNext.value = previous.hasNext
    return
  }
  const snapshot: PageSnapshot = {
    queries: queries.value,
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
      items: DnsQuery[]
      has_more_older: boolean
      older_cursor: string | null
      newer_cursor: string | null
    }>(
      `/api/v1/dns/queries${queryString({
        limit: pageSize.value,
        cursor: cursor || '',
        dir: 'older',
        qname: appliedFilters.value.qname,
        action: appliedFilters.value.action,
        qtype: appliedFilters.value.qtype,
        client_ip: appliedFilters.value.client_ip,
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
    queries.value = response.items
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

let filterTimerValue: number | undefined

function applyFilters() {
  window.clearTimeout(filterTimerValue)
  filterTimerValue = undefined
  appliedFilters.value = {
    ...filters.value,
    qname: filters.value.qname.trim(),
    client_ip: filters.value.client_ip.trim(),
  }
  load('first')
}

function queueFilters() {
  window.clearTimeout(filterTimerValue)
  filterTimerValue = window.setTimeout(applyFilters, 300)
}

function clearFilters() {
  window.clearTimeout(filterTimerValue)
  filterTimerValue = undefined
  todayPreset.value = true
  filters.value = {
    qname: '',
    action: '',
    qtype: '',
    client_ip: '',
    ...todayRange(),
  }
  appliedFilters.value = { ...filters.value }
  load('first')
}

function onRangeChange(range: { since: string; until: string }) {
  filters.value.since = range.since
  filters.value.until = range.until
  const today = todayRange()
  todayPreset.value = range.since === today.since && range.until === today.until
  applyFilters()
}

function changePageSize(value: number) {
  window.clearTimeout(filterTimerValue)
  filterTimerValue = undefined
  pageSize.value = value
  load('first')
}

let timer: number | undefined
onMounted(() => {
  load('first')
  timer = window.setInterval(() => {
    if (page.value === 1) load('refresh')
  }, 20_000)
})
onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
  if (filterTimerValue) window.clearTimeout(filterTimerValue)
  requestSeq += 1
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2 min-[1440px]:flex-nowrap">
        <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <label class="relative w-[200px] min-w-[160px] max-w-full shrink-0">
          <span class="sr-only">{{ t('dns.qname') }}</span>
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input v-model="filters.qname" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('dns.qname')" @input="queueFilters" @keydown.enter.prevent="applyFilters" />
        </label>
        <select v-model="filters.qtype" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('dns.qtype')" @change="applyFilters">
          <option value="">{{ t('dns.allTypes') }}</option>
          <option v-for="type in dnsQtypeFilter" :key="type" :value="String(type)">{{ qtypeLabel(type) }}</option>
        </select>
        <select v-model="filters.action" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('common.action')" @change="applyFilters">
          <option value="">{{ t('live.allAction') }}</option>
          <option v-for="action in dnsActions" :key="action" :value="action">{{ dnsActionLabel(action) }}</option>
        </select>
        <input v-model="filters.client_ip" class="input filter-ip h-8 py-1 text-[11.5px]" :placeholder="t('traffic.filterClient')" :aria-label="t('traffic.filterClient')" @input="queueFilters" @keydown.enter.prevent="applyFilters" />
        <DateTimeRangePicker :since="filters.since" :until="filters.until" @change="onRangeChange" />
        <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :disabled="loading" :title="t('common.refresh')" :aria-label="t('common.refresh')" @click="load('refresh')">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
        </button>
        <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearFilters">
          <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
        </button>
      </div>
    </section>

    <p v-if="error" class="error-banner flex shrink-0 items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load('refresh')">{{ t('common.retry') }}</button>
    </p>

    <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <DnsQueryRowsTable :rows="queries" :loading="loading && !queries.length" :reset-key="listKey">
        <template #empty>
          <EmptyState :title="t('dns.emptyQueries')" />
        </template>
      </DnsQueryRowsTable>
      <div v-if="queries.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="page"
          :count="queries.length"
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
  </div>
</template>
