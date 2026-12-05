<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, type Component } from 'vue'
import { RouterLink } from 'vue-router'
import {
  Activity,
  ArrowUpRight,
  CheckCircle2,
  Database,
  Globe2,
  Info,
  KeyRound,
  Radio,
  ShieldAlert,
  ShieldCheck,
} from '@lucide/vue'

import StatCard from '../components/StatCard.vue'
import { ApiError, api, type DashboardResponse, type SeriesPoint } from '../lib/api'
import { daysUntil, formatBytes, formatNumber, formatTime, formatUptime } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { actionDotColor, dnsActionStyle } from '../lib/ui'

const { t } = useI18n()
const data = ref<DashboardResponse | null>(null)
const error = ref('')
const loading = ref(true)
const range = ref<24 | 168>(24)
const series = ref<SeriesPoint[]>([])
const refreshing = ref(false)

const statIcons: Component[] = [Activity, Database, Radio, ShieldCheck]
const rangeOptions = computed(() => [
  { value: 24 as const, label: t('dashboard.range24h') },
  { value: 168 as const, label: t('dashboard.range7d') },
])

const heroHealthy = computed(() => Boolean(data.value) && !error.value)
const heroMode = computed(() => {
  if (data.value?.mode === 'unified_egress') return t('topbar.mode.unified')
  if (data.value?.mode === 'on_demand_proxy') return t('topbar.mode.onDemand')
  return '—'
})
const escapeMode = computed(() => data.value?.escape ?? 'normal')
function escapeLabel(mode: string) {
  return t(`settings.escapeMode.${mode}`)
}
function sourceLabel(source?: string | null) {
  return source ? t(`certs.${source}`) : '—'
}

function dnsActionLabel(action: string) {
  return t(`dns.action.${action}`)
}
const activeCa = computed(() => data.value?.ca.find((ca) => ca.is_active) ?? null)
const caDays = computed(() => (activeCa.value ? daysUntil(activeCa.value.not_after) : 0))
const uptime = computed(() => formatUptime(data.value?.uptime_secs ?? 0))
const bytesTotal = computed(
  () => (data.value?.stats.bytes_in_24h ?? 0) + (data.value?.stats.bytes_out_24h ?? 0),
)

const cards = computed(() => {
  const stats = data.value?.stats
  const ready = data.value !== null
  return [
    {
      label: t('dashboard.stats.requests'),
      value: ready ? formatNumber(stats?.requests_24h ?? 0) : '—',
      delta: ready ? `${formatNumber(stats?.blocked_24h ?? 0)} ${t('action.block')}` : '—',
      hint: t('dashboard.stats.requestsHint'),
      tone: 'blue' as const,
      spark: series.value.slice(-12).map((point) => point.requests),
    },
    {
      label: t('dashboard.stats.data'),
      value: ready ? formatBytes(bytesTotal.value) : '—',
      delta: ready ? `${formatBytes(stats?.bytes_in_24h ?? 0)} ${t('sessions.bytesUp')}` : '—',
      hint: ready
        ? `${formatBytes(stats?.bytes_out_24h ?? 0)} ${t('sessions.bytesDown')}`
        : t('dashboard.stats.dataHint'),
      tone: 'teal' as const,
      spark: series.value.slice(-12).map((point) => point.bytes_out + point.bytes_in),
    },
    {
      label: t('dashboard.stats.sessions'),
      value: ready ? formatNumber(stats?.connections_24h ?? 0) : '—',
      delta: ready ? `${formatNumber(stats?.errors_24h ?? 0)} ${t('traffic.error')}` : '—',
      hint: t('dashboard.stats.sessionsHint'),
      tone: 'violet' as const,
      spark: series.value.slice(-12).map((point) => point.errors),
    },
    {
      label: t('dashboard.stats.rules'),
      value: ready ? formatNumber(stats?.active_rules ?? 0) : '—',
      delta: ready ? `${formatNumber(stats?.dns_policies ?? 0)} ${t('dns.policies')}` : '—',
      hint: t('dashboard.stats.rulesHint'),
      tone: 'orange' as const,
      spark: [] as number[],
    },
  ]
})

const rangeTotals = computed(() =>
  series.value.reduce(
    (totals, point) => ({
      requests: totals.requests + point.requests,
      bytes: totals.bytes + point.bytes_in + point.bytes_out,
      errors: totals.errors + point.errors,
    }),
    { requests: 0, bytes: 0, errors: 0 },
  ),
)
const rangeUnit = computed(() => (range.value === 24 ? '24h' : '7d'))
const trafficSubtitle = computed(() =>
  t(range.value === 24 ? 'dashboard.traffic.subtitle' : 'dashboard.traffic.subtitle7d'),
)

const protocolRows = computed(() => {
  const raw = data.value?.protocols ?? []
  if (!raw.length) return []
  const palette = ['var(--accent)', 'var(--teal)', 'var(--violet)', 'var(--warning)', 'var(--muted)']
  const total = raw.reduce((sum, item) => sum + item.requests, 0) || 1
  return raw.slice(0, 5).map((item, index) => ({
    name: item.protocol || 'HTTP',
    percent: Math.round((item.requests / total) * 100),
    requests: item.requests,
    color: palette[index % palette.length],
  }))
})

const conicGradient = computed(() => {
  if (!protocolRows.value.length) return 'conic-gradient(var(--surface-3) 0% 100%)'
  let offset = 0
  const stops = protocolRows.value.map((item) => {
    const start = offset
    offset += item.percent
    return `${item.color} ${start}% ${offset}%`
  })
  if (offset < 100) stops.push(`var(--surface-3) ${offset}% 100%`)
  return `conic-gradient(${stops.join(', ')})`
})

const protocolTotal = computed(() =>
  (data.value?.protocols ?? []).reduce((sum, item) => sum + item.requests, 0),
)

const maxRequests = computed(() => Math.max(1, ...series.value.map((point) => point.requests)))
const maxBytes = computed(() =>
  Math.max(1, ...series.value.map((point) => point.bytes_in + point.bytes_out)),
)

function buildPath(values: number[], max: number) {
  if (!values.length) return ''
  if (values.length === 1) {
    const y = 200 - (values[0] / max) * 180
    return `M0 ${y} L720 ${y}`
  }
  const step = 720 / (values.length - 1)
  return values
    .map((value, index) => {
      const x = index * step
      const y = 200 - (value / max) * 180
      return `${index === 0 ? 'M' : 'L'}${x.toFixed(1)} ${y.toFixed(1)}`
    })
    .join(' ')
}

const requestPath = computed(() => buildPath(series.value.map((point) => point.requests), maxRequests.value))
const bytesPath = computed(() =>
  buildPath(series.value.map((point) => point.bytes_in + point.bytes_out), maxBytes.value),
)
const areaPath = computed(() =>
  requestPath.value ? `${requestPath.value} L720 220 L0 220 Z` : '',
)

const topHosts = computed(() => data.value?.top_hosts ?? [])

const alerts = computed(() => {
  const result: { tone: 'warning' | 'info'; title: string; body: string }[] = []
  if (activeCa.value && caDays.value < 60) {
    result.push({
      tone: 'warning',
      title: t('dashboard.ca.title'),
      body: `${activeCa.value.name} · ${caDays.value} ${t('dashboard.ca.days')}`,
    })
  }
  if ((data.value?.stats.errors_24h ?? 0) > 0) {
    result.push({
      tone: 'warning',
      title: t('dashboard.alerts.errors'),
      body: `${formatNumber(data.value?.stats.errors_24h ?? 0)} 4xx/5xx · ${formatNumber(data.value?.stats.blocked_24h ?? 0)} ${t('action.block')}`,
    })
  }
  if (!activeCa.value) {
    result.push({
      tone: 'info',
      title: t('certs.caEmpty'),
      body: t('certs.caSubtitle'),
    })
  }
  if (escapeMode.value !== 'normal') {
    result.push({
      tone: 'warning',
      title: t('settings.escape'),
      body: escapeLabel(escapeMode.value),
    })
  }
  if (!result.length) {
    result.push({
      tone: 'info',
      title: t('status.healthy'),
      body: t('dashboard.subtitle'),
    })
  }
  return result.slice(0, 3)
})

let loadSeq = 0
async function load(showLoading = true) {
  const seq = ++loadSeq
  if (showLoading) loading.value = true
  else refreshing.value = true
  error.value = ''
  try {
    const response = await api<DashboardResponse>('/api/v1/dashboard')
    if (seq !== loadSeq) return
    data.value = response
    if (range.value === 24) series.value = response.series
    else void loadSeries(range.value)
  } catch (cause) {
    if (seq === loadSeq) error.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    if (seq === loadSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

let seriesSeq = 0
async function loadSeries(hours: 24 | 168) {
  const seq = ++seriesSeq
  try {
    const response = await api<{ series: SeriesPoint[] }>(`/api/v1/dashboard/series?hours=${hours}`)
    if (seq !== seriesSeq) return
    series.value = response.series
    range.value = hours
  } catch {
    // Keep the existing range and series if the request fails.
  }
}

let timer: number | undefined
onMounted(() => {
  load()
  timer = window.setInterval(() => load(false), 15_000)
})
onBeforeUnmount(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<template>
  <div class="mx-auto max-w-[1480px]">
    <p v-if="error" class="error-banner mb-3 flex items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load()">{{ t('common.retry') }}</button>
    </p>

    <section class="hero-card soft-enter mb-3 p-5 sm:mb-4 sm:p-8">
      <div class="relative z-10 flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
        <div class="flex items-start gap-4">
          <div class="hero-status-icon">
            <CheckCircle2 v-if="heroHealthy" class="h-7 w-7" :stroke-width="2" />
            <ShieldAlert v-else class="h-7 w-7" :stroke-width="2" />
          </div>
          <div class="min-w-0">
            <p class="text-[10px] font-semibold uppercase tracking-[0.2em] text-white/70">
              {{ t('dashboard.eyebrow') }}
            </p>
            <p class="mt-2 truncate text-[17px] font-medium text-white/90 sm:text-[20px]">
              {{ t(heroHealthy ? 'dashboard.hero.listening' : 'dashboard.hero.unavailable') }}
            </p>
            <div class="mt-3 flex flex-wrap items-center gap-2">
              <span class="hero-pill">
                <span class="h-1.5 w-1.5 rounded-full bg-white"></span>
                {{ heroMode }}
              </span>
              <span class="hero-pill">v{{ data?.version ?? '—' }}</span>
              <span v-if="escapeMode !== 'normal'" class="hero-pill">{{ escapeLabel(escapeMode) }}</span>
            </div>
          </div>
        </div>

        <div class="flex flex-wrap gap-2">
          <RouterLink to="/live" class="hero-btn">
            <Activity class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ t('dashboard.liveTail') }}
          </RouterLink>
          <RouterLink to="/settings" class="hero-btn">
            <ShieldCheck class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ t('dashboard.escape') }}
          </RouterLink>
        </div>
      </div>

      <div class="relative z-10 mt-6 grid grid-cols-2 gap-3 border-t border-white/15 pt-4 sm:mt-8 sm:gap-4 sm:pt-5 lg:grid-cols-4">
        <div class="hero-metric">
          <p class="text-[10px] uppercase tracking-[0.16em] text-white/65">{{ t('dashboard.hero.uptime') }}</p>
          <p class="stat-value mt-1 whitespace-nowrap text-[20px] font-semibold text-white sm:text-[24px]">{{ data ? uptime : '—' }}</p>
        </div>
        <div class="hero-metric">
          <p class="text-[10px] uppercase tracking-[0.16em] text-white/65">{{ t('dashboard.hero.rules') }}</p>
          <p class="stat-value mt-1 whitespace-nowrap text-[20px] font-semibold text-white sm:text-[24px]">
            {{ data ? formatNumber(data.stats.active_rules) : '—' }}
          </p>
        </div>
        <div class="hero-metric">
          <p class="text-[10px] uppercase tracking-[0.16em] text-white/65">{{ t('dashboard.hero.cert') }}</p>
          <p class="stat-value mt-1 whitespace-nowrap text-[20px] font-semibold text-white sm:text-[24px]">
            {{ activeCa ? `${caDays} ${t('dashboard.ca.days')}` : '—' }}
          </p>
        </div>
        <div class="hero-metric">
          <p class="text-[10px] uppercase tracking-[0.16em] text-white/65">{{ t('dashboard.dns.queries') }}</p>
          <p class="stat-value mt-1 whitespace-nowrap text-[20px] font-semibold text-white sm:text-[24px]">
            {{ data ? formatNumber(data.stats.dns_24h) : '—' }}
          </p>
        </div>
      </div>
    </section>

    <section class="grid grid-cols-1 gap-3 pb-3 min-[300px]:grid-cols-2 sm:gap-4 sm:pb-5 lg:grid-cols-4">
      <StatCard
        v-for="(card, index) in cards"
        :key="card.label"
        :label="card.label"
        :value="loading && !data ? '—' : card.value"
        :delta="card.delta"
        :hint="card.hint"
        :tone="card.tone"
        :spark="card.spark"
        :icon="statIcons[index]"
      />
    </section>

    <section class="grid grid-cols-12 gap-4">
      <article class="card card-hover soft-enter-delay col-span-12 p-5 lg:col-span-8">
        <header class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.traffic.title') }}</h2>
            <p class="mt-1 text-[11px] text-muted">{{ trafficSubtitle }}</p>
          </div>
          <div class="flex items-center gap-1 rounded-xl bg-surface-2 p-1">
            <button
              v-for="item in rangeOptions"
              :key="item.value"
              type="button"
              class="rounded-lg px-2.5 py-1 text-[11px] transition"
              :class="range === item.value ? 'bg-surface text-text shadow-sm' : 'text-muted hover:text-text'"
              @click="loadSeries(item.value)"
            >
              {{ item.label }}
            </button>
          </div>
        </header>

        <div class="mt-4 grid grid-cols-1 gap-3 min-[320px]:grid-cols-3 sm:mt-5 sm:gap-4">
          <div>
            <p class="eyebrow">{{ t('dashboard.traffic.requests') }}</p>
            <p class="stat-value mt-1 whitespace-nowrap text-[17px] font-semibold text-text sm:text-[22px]">
              {{ data ? formatNumber(rangeTotals.requests) : '—' }}
            </p>
            <p class="mt-1 text-[10px] text-muted">{{ rangeUnit }}</p>
          </div>
          <div>
            <p class="eyebrow">{{ t('dashboard.traffic.bytes') }}</p>
            <p class="stat-value mt-1 whitespace-nowrap text-[17px] font-semibold text-text sm:text-[22px]">
              {{ data ? formatBytes(rangeTotals.bytes) : '—' }}
            </p>
            <p class="mt-1 text-[10px] text-muted">{{ rangeUnit }}</p>
          </div>
          <div>
            <p class="eyebrow">{{ t('traffic.error') }}</p>
            <p class="stat-value mt-1 whitespace-nowrap text-[17px] font-semibold text-text sm:text-[22px]">
              {{ data ? formatNumber(rangeTotals.errors) : '—' }}
            </p>
            <p class="mt-1 text-[10px] text-muted">{{ rangeUnit }}</p>
          </div>
        </div>

        <div class="relative mt-4 h-[238px]">
          <div class="chart-grid absolute inset-x-0 bottom-7 top-4 rounded-lg"></div>
          <div v-if="!series.length" class="absolute inset-0 flex items-center justify-center">
            <span class="text-[11px] text-muted">{{ t('common.empty') }}</span>
          </div>
          <svg
            v-else
            viewBox="0 0 720 220"
            preserveAspectRatio="none"
            class="relative h-[200px] w-full"
            aria-hidden="true"
          >
            <defs>
              <linearGradient id="traffic-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.2" />
                <stop offset="100%" stop-color="var(--accent)" stop-opacity="0" />
              </linearGradient>
            </defs>
            <path v-if="areaPath" :d="areaPath" fill="url(#traffic-fill)" />
            <path
              v-if="requestPath"
              :d="requestPath"
              fill="none"
              stroke="var(--accent)"
              stroke-width="2.5"
              stroke-linecap="round"
              vector-effect="non-scaling-stroke"
            />
            <path
              v-if="bytesPath"
              :d="bytesPath"
              fill="none"
              stroke="var(--teal)"
              stroke-width="1.5"
              stroke-dasharray="5 7"
              stroke-linecap="round"
              opacity="0.55"
              vector-effect="non-scaling-stroke"
            />
          </svg>
          <div class="flex items-center justify-between px-1 text-[10px] text-muted">
            <span>{{ series.length ? formatTime(series[0].bucket, true) : '—' }}</span>
            <span>{{ series.length ? formatTime(series[series.length - 1].bucket, true) : '—' }}</span>
          </div>
        </div>

        <div class="mt-2 flex items-center gap-5 text-[11px] text-muted">
          <span class="inline-flex items-center gap-2">
            <span class="h-1.5 w-1.5 rounded-full" style="background: var(--accent)"></span>
            {{ t('dashboard.traffic.requests') }}
          </span>
          <span class="inline-flex items-center gap-2">
            <span class="h-1.5 w-1.5 rounded-full" style="background: var(--teal)"></span>
            {{ t('dashboard.traffic.bytes') }}
          </span>
          <span v-if="refreshing" class="ml-auto text-[10px]">{{ t('common.loading') }}</span>
        </div>
      </article>

      <article class="card card-hover soft-enter-delay col-span-12 p-5 lg:col-span-4">
        <header>
          <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.protocols.title') }}</h2>
          <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.protocols.subtitle') }}</p>
        </header>

        <div class="mt-7 flex justify-center">
          <div
            class="relative flex h-[172px] w-[172px] items-center justify-center rounded-full"
            :style="{ background: conicGradient }"
          >
            <div class="flex h-[116px] w-[116px] flex-col items-center justify-center rounded-full bg-surface">
              <span class="stat-value text-[26px] font-semibold leading-none text-text">{{ data ? formatNumber(protocolTotal) : '—' }}</span>
              <span class="mt-2 text-[9px] uppercase tracking-[0.16em] text-muted">
                {{ t('dashboard.traffic.requests') }}
              </span>
            </div>
          </div>
        </div>

        <ul class="mt-7 space-y-3">
          <li v-for="item in protocolRows" :key="item.name" class="flex items-center gap-3 text-[12px]">
            <span class="h-2 w-2 rounded-full" :style="{ background: item.color }"></span>
            <span class="min-w-0 flex-1 truncate text-text" :title="item.name">{{ item.name }}</span>
            <span class="ml-auto font-mono text-[11px] text-muted">{{ item.percent }}%</span>
          </li>
          <li v-if="!protocolRows.length" class="text-[11px] text-muted">{{ t('common.empty') }}</li>
        </ul>
      </article>

      <div class="col-span-12 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <article class="card p-5">
          <header>
            <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.system.title') }}</h2>
            <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.system.subtitle') }}</p>
          </header>
          <div class="mt-5 space-y-3 text-[11px]">
            <div class="flex items-center justify-between gap-3">
              <span class="text-muted">{{ t('dashboard.ca.title') }}</span>
              <span class="truncate font-medium text-text" :title="activeCa?.name ?? t('certs.caEmpty')">{{ activeCa?.name ?? t('certs.caEmpty') }}</span>
            </div>
            <div class="flex items-center justify-between gap-3">
              <span class="text-muted">{{ t('settings.escape') }}</span>
              <span class="font-mono text-text">{{ escapeLabel(escapeMode) }}</span>
            </div>
            <div class="flex items-center justify-between gap-3">
              <span class="text-muted">{{ t('dashboard.hero.rules') }}</span>
              <span class="font-mono text-text">{{ data ? formatNumber(data.stats.active_rules) : '—' }}</span>
            </div>
            <div class="flex items-center justify-between gap-3">
              <span class="text-muted">{{ t('dns.policies') }}</span>
              <span class="font-mono text-text">{{ data ? formatNumber(data.stats.dns_policies) : '—' }}</span>
            </div>
            <div class="flex items-center justify-between gap-3">
              <span class="text-muted">{{ t('dashboard.stats.sessions') }}</span>
              <span class="font-mono text-text">{{ data ? formatNumber(data.stats.connections_24h) : '—' }}</span>
            </div>
          </div>
        </article>

        <article class="card p-5">
          <header class="flex items-start justify-between gap-3">
            <div>
              <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.dns.title') }}</h2>
              <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.dns.subtitle') }}</p>
            </div>
            <span class="flex h-8 w-8 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
              <Globe2 class="h-4 w-4" :stroke-width="1.8" />
            </span>
          </header>
          <div class="mt-5 flex items-end justify-between">
            <div>
              <p class="stat-value text-[28px] font-semibold leading-none text-text">
                {{ data ? formatNumber(data.stats.dns_24h) : '—' }}
              </p>
              <p class="mt-1.5 text-[10px] uppercase tracking-[0.12em] text-muted">
                {{ t('dashboard.dns.queries') }}
              </p>
            </div>
            <RouterLink to="/dns-audit" class="text-[11px] font-medium text-accent-strong">{{ t('dashboard.live.viewAll') }}</RouterLink>
          </div>
          <div class="mt-4 space-y-2 text-[11px]">
            <div v-for="query in (data?.dns_recent ?? []).slice(0, 3)" :key="query.id" class="flex items-center gap-2">
              <span class="min-w-0 flex-1 truncate font-mono text-text" :title="query.qname">{{ query.qname }}</span>
              <span class="pill" :style="dnsActionStyle(query.action)">{{ dnsActionLabel(query.action) }}</span>
            </div>
            <p v-if="!data?.dns_recent.length" class="text-muted">{{ t('dns.emptyQueries') }}</p>
          </div>
        </article>

        <article class="card p-5">
          <header class="flex items-start justify-between gap-3">
            <div>
              <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.ca.title') }}</h2>
              <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.ca.subtitle') }}</p>
            </div>
            <span class="flex h-8 w-8 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
              <KeyRound class="h-4 w-4" :stroke-width="1.8" />
            </span>
          </header>
          <div class="mt-5 flex items-center justify-between gap-3">
            <div class="min-w-0">
              <p class="truncate font-mono text-[12px] text-text" :title="activeCa?.name ?? '—'">{{ activeCa?.name ?? '—' }}</p>
              <p class="mt-1 text-[10px] text-muted">
                {{ t('dashboard.ca.valid') }} {{ activeCa ? caDays : 0 }} {{ t('dashboard.ca.days') }}
              </p>
            </div>
            <span class="pill" style="background: var(--accent-soft); color: var(--accent-strong)">
              {{ activeCa ? t('dashboard.ca.managed') : t('certs.inactive') }}
            </span>
          </div>
          <div class="mt-4 space-y-2 text-[11px]">
            <div class="flex items-center justify-between">
              <span class="text-muted">{{ t('dashboard.ca.algorithm') }}</span>
              <span class="font-mono text-text">{{ activeCa?.key_type ?? '—' }}</span>
            </div>
            <div class="flex items-center justify-between">
              <span class="text-muted">{{ t('certs.source') }}</span>
              <span class="font-mono text-text">{{ sourceLabel(activeCa?.source) }}</span>
            </div>
          </div>
        </article>
      </div>

      <article class="card col-span-12 p-5 lg:col-span-8">
        <header class="flex items-start justify-between gap-3">
          <div>
            <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.hosts.title') }}</h2>
            <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.top_hosts') }}</p>
          </div>
          <RouterLink to="/traffic" class="inline-flex items-center gap-1 text-[11px] font-medium text-accent-strong">
            {{ t('dashboard.live.viewAll') }}
            <ArrowUpRight class="h-3 w-3" :stroke-width="1.8" />
          </RouterLink>
        </header>

        <div class="mt-4 divide-y divide-line">
          <div v-for="host in topHosts" :key="host.host" class="flex items-center gap-2 py-3 first:pt-1 last:pb-1 sm:gap-3">
            <span class="h-1.5 w-1.5 rounded-full" :style="{ background: actionDotColor('allow') }"></span>
            <span class="min-w-0 flex-1 truncate font-mono text-[12px] text-text" :title="host.host">{{ host.host }}</span>
            <span class="ml-auto font-mono text-[11px] text-muted">{{ formatNumber(host.requests) }}</span>
            <span class="w-[72px] shrink-0 whitespace-nowrap text-right font-mono text-[11px] text-muted">
              {{ formatBytes(host.bytes) }}
            </span>
          </div>
          <p v-if="!topHosts.length" class="py-8 text-center text-[11px] text-muted">{{ t('common.empty') }}</p>
        </div>
      </article>

      <article class="card col-span-12 p-5 lg:col-span-4">
        <header>
          <h2 class="text-[15px] font-semibold text-text">{{ t('dashboard.alerts.title') }}</h2>
          <p class="mt-1 text-[11px] text-muted">{{ t('dashboard.alerts.subtitle') }}</p>
        </header>

        <div class="mt-4 space-y-4">
          <div v-for="alert in alerts" :key="alert.title" class="flex gap-3">
            <span
              class="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg"
              :style="{
                background: alert.tone === 'warning' ? 'var(--warning-soft)' : 'var(--surface-2)',
                color: alert.tone === 'warning' ? 'var(--warning)' : 'var(--muted)',
              }"
            >
              <ShieldAlert v-if="alert.tone === 'warning'" class="h-3.5 w-3.5" :stroke-width="1.8" />
              <Info v-else class="h-3.5 w-3.5" :stroke-width="1.8" />
            </span>
            <div class="min-w-0">
              <p class="text-[12px] font-medium text-text">{{ alert.title }}</p>
              <p class="mt-1 text-[11px] leading-5 text-muted">{{ alert.body }}</p>
            </div>
          </div>
        </div>
      </article>
    </section>
  </div>
</template>
