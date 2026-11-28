<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Filter, RefreshCw, RotateCcw, Search } from '@lucide/vue'

import DateTimeRangePicker from '../components/DateTimeRangePicker.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import { ApiError, api, queryString, type AuditRow } from '../lib/api'
import { formatTime } from '../lib/format'
import { toInclusiveIso, toIso, todayRange } from '../lib/date-range'
import { useI18n } from '../lib/i18n'

const { t } = useI18n()
const rows = ref<AuditRow[]>([])
const loading = ref(true)
const error = ref('')

const auditActions = [
  'auth.login', 'auth.login_failed', 'auth.password_changed',
  'ca.activate', 'ca.delete', 'ca.generate', 'ca.upload',
  'dns.settings.update', 'dns_policy.create', 'dns_policy.update', 'dns_policy.delete',
  'escape.set', 'group.create', 'group.update', 'group.delete',
  'host_cert.delete', 'host_cert.enabled', 'host_cert.upload',
  'retention.update', 'rule.create', 'rule.update', 'rule.delete', 'rule.enabled',
  'system.settings.update',
]

const filters = ref({ q: '', action: '', ...todayRange() })
const appliedFilters = ref({ ...filters.value })
const pageSize = ref(50)
const page = ref(1)
const olderCursor = ref<string | null>(null)
const newerCursor = ref<string | null>(null)
const pageCursor = ref<string | null>(null)
const hasNext = ref(false)
const hasPrev = computed(() => history.value.length > 0)
let requestSeq = 0
let filterTimer: number | undefined

interface PageSnapshot {
  rows: AuditRow[]
  page: number
  pageCursor: string | null
  olderCursor: string | null
  newerCursor: string | null
  hasNext: boolean
}
const history = ref<PageSnapshot[]>([])
const hasFilters = computed(() => !!(appliedFilters.value.q || appliedFilters.value.action || appliedFilters.value.since || appliedFilters.value.until))

function actionLabel(action: string) {
  const key = `audit.action.${action}`
  const label = t(key)
  return label === key ? action : label
}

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
  const cursor = mode === 'next' ? olderCursor.value : mode === 'first' ? null : pageCursor.value
  const seq = ++requestSeq
  loading.value = true
  error.value = ''
  try {
    const response = await api<{
      items: AuditRow[]
      has_more_older: boolean
      older_cursor: string | null
      newer_cursor: string | null
    }>(
      `/api/v1/audit${queryString({
        limit: pageSize.value,
        cursor: cursor || '',
        dir: 'older',
        q: appliedFilters.value.q,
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

function applyFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  appliedFilters.value = { ...filters.value, q: filters.value.q.trim() }
  load('first')
}

function queueFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(applyFilters, 300)
}

function clearFilters() {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  filters.value = { q: '', action: '', ...todayRange() }
  appliedFilters.value = { ...filters.value }
  load('first')
}

function onRangeChange(range: { since: string; until: string }) {
  filters.value.since = range.since
  filters.value.until = range.until
  applyFilters()
}

function changePageSize(value: number) {
  window.clearTimeout(filterTimer)
  filterTimer = undefined
  pageSize.value = value
  load('first')
}

function detailText(value: unknown) {
  if (!value) return '—'
  try {
    return JSON.stringify(value)
  } catch {
    return String(value)
  }
}

onMounted(() => load('first'))
onBeforeUnmount(() => {
  if (filterTimer) window.clearTimeout(filterTimer)
  requestSeq += 1
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <label class="relative w-[220px] min-w-[180px] max-w-full shrink-0">
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input
            v-model="filters.q"
            class="input h-8 w-full py-1 pl-8 text-[11.5px]"
            :placeholder="t('audit.searchPlaceholder')"
            :aria-label="t('audit.searchPlaceholder')"
            @input="queueFilters"
            @keydown.enter.prevent="applyFilters"
          />
        </label>
        <select v-model="filters.action" class="select h-8 w-[170px] py-0 text-[11.5px]" :aria-label="t('audit.action')" @change="applyFilters">
          <option value="">{{ t('audit.allActions') }}</option>
          <option v-for="action in auditActions" :key="action" :value="action">{{ actionLabel(action) }}</option>
        </select>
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
      <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: 160px 150px 160px minmax(0, 1fr) minmax(0, 1.2fr)">
        <span>{{ t('table.time') }}</span>
        <span>{{ t('audit.actor') }}</span>
        <span>{{ t('audit.action') }}</span>
        <span>{{ t('audit.target') }}</span>
        <span>{{ t('audit.detail') }}</span>
      </div>

      <div class="scroll-thin min-h-0 flex-1 overflow-y-auto">
        <ul class="divide-y divide-line xl:hidden">
          <li v-for="row in rows" :key="row.id" class="flex h-[46px] items-center gap-2 px-3">
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5">
                <span class="pill shrink-0 bg-surface-2 text-[9px] text-muted" :title="row.action">{{ actionLabel(row.action) }}</span>
                <span class="min-w-0 truncate text-[11.5px] font-medium text-text" :title="row.actor">{{ row.actor }}</span>
                <span class="ml-auto shrink-0 font-mono text-[9.5px] text-muted">{{ formatTime(row.ts, true) }}</span>
              </div>
              <div class="mt-0.5 flex items-center gap-1.5">
                <span class="min-w-0 truncate font-mono text-[9px] text-muted" :title="row.target || '—'">{{ row.target || '—' }}</span>
                <span v-if="row.detail" class="min-w-0 truncate font-mono text-[9px] text-muted" :title="detailText(row.detail)">{{ detailText(row.detail) }}</span>
              </div>
            </div>
          </li>
        </ul>

        <div class="hidden xl:block">
          <div
            v-for="row in rows"
            :key="row.id"
            class="grid h-[38px] items-center gap-2 border-b border-line/30 px-4"
            style="grid-template-columns: 160px 150px 160px minmax(0, 1fr) minmax(0, 1.2fr)"
          >
            <div class="whitespace-nowrap font-mono text-[10px] text-muted">{{ formatTime(row.ts, true) }}</div>
            <div class="truncate text-[11.5px] text-text" :title="row.actor">{{ row.actor }}</div>
            <div class="min-w-0"><span class="pill max-w-full truncate bg-surface-2 text-muted" :title="row.action">{{ actionLabel(row.action) }}</span></div>
            <div class="truncate font-mono text-[10px] text-muted" :title="row.target || '—'">{{ row.target || '—' }}</div>
            <div class="truncate font-mono text-[10px] text-muted" :title="detailText(row.detail)">{{ detailText(row.detail) }}</div>
          </div>
        </div>

        <EmptyState v-if="!loading && !rows.length" :title="hasFilters ? t('common.noResults') : t('audit.empty')" />
        <div v-if="loading && !rows.length" class="py-12 text-center text-[11px] text-muted">{{ t('common.loading') }}</div>
      </div>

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
  </div>
</template>
