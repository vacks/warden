<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Archive, Clock3, Database, FileText, Globe2, RefreshCw, Save } from '@lucide/vue'

import PageHeader from '../components/PageHeader.vue'
import { ApiError, api, type RetentionSettings } from '../lib/api'
import { formatBytes, formatNumber } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

interface RetentionStats {
  database_bytes: number
  metadata: {
    transactions: number
    connections: number
    details: number
    expired_transactions: number
    expired_connections: number
    expired_details: number
  }
  body: {
    rows: number
    bytes: number
    expired_rows: number
    streams: number
    expired_streams: number
  }
  dns: { rows: number; expired_rows: number }
  audit: { rows: number; expired_rows: number }
}

const { t } = useI18n()
const form = ref<RetentionSettings>({
  metadata_days: 30,
  body_days: 7,
  dns_days: 7,
  audit_days: 90,
  interval_secs: 3600,
  enabled: true,
})
const stats = ref<RetentionStats | null>(null)
const loading = ref(true)
const saving = ref(false)
const error = ref('')

const fields = [
  { key: 'metadata_days' as const, labelKey: 'retention.metadataDays', icon: Database, tone: 'blue' },
  { key: 'body_days' as const, labelKey: 'retention.bodyDays', icon: Archive, tone: 'teal' },
  { key: 'dns_days' as const, labelKey: 'retention.dnsDays', icon: RefreshCw, tone: 'violet' },
  { key: 'audit_days' as const, labelKey: 'retention.auditDays', icon: FileText, tone: 'orange' },
]

async function loadStats() {
  try {
    stats.value = await api<RetentionStats>('/api/v1/retention/stats')
  } catch {
    stats.value = null
  }
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [retention] = await Promise.all([
      api<RetentionSettings>('/api/v1/settings/retention'),
      loadStats(),
    ])
    form.value = retention
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    loading.value = false
  }
}

async function save() {
  if (saving.value) return
  saving.value = true
  error.value = ''
  try {
    form.value = await api<RetentionSettings>('/api/v1/settings/retention', {
      method: 'PUT',
      body: JSON.stringify(form.value),
    })
    await loadStats()
    toast.success(t('retention.saved'))
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  } finally {
    saving.value = false
  }
}

function toneStyle(tone: string) {
  switch (tone) {
    case 'teal':
      return { background: 'var(--teal-soft)', color: 'var(--teal)' }
    case 'violet':
      return { background: 'var(--violet-soft)', color: 'var(--violet)' }
    case 'orange':
      return { background: 'var(--warning-soft)', color: 'var(--warning)' }
    default:
      return { background: 'var(--accent-soft)', color: 'var(--accent-strong)' }
  }
}

const statCards = computed(() => {
  const s = stats.value
  if (!s) return []
  const metadataRows = s.metadata.transactions + s.metadata.connections + s.metadata.details
  const metadataExpired =
    s.metadata.expired_transactions + s.metadata.expired_connections + s.metadata.expired_details
  const bodyExpired = s.body.expired_rows + s.body.expired_streams
  return [
    {
      key: 'metadata',
      title: t('retention.stats.metadata'),
      icon: Database,
      tone: 'blue',
      value: formatNumber(metadataRows),
      unit: t('retention.stats.rows'),
      detail: t('retention.stats.metadataDetail', {
        transactions: formatNumber(s.metadata.transactions),
        connections: formatNumber(s.metadata.connections),
      }),
      days: form.value.metadata_days,
      expired: metadataExpired,
    },
    {
      key: 'body',
      title: t('retention.stats.body'),
      icon: Archive,
      tone: 'teal',
      value: formatBytes(s.body.bytes),
      unit: '',
      detail: t('retention.stats.bodyDetail', {
        rows: formatNumber(s.body.rows),
        streams: formatNumber(s.body.streams),
      }),
      days: form.value.body_days,
      expired: bodyExpired,
    },
    {
      key: 'dns',
      title: t('retention.stats.dns'),
      icon: Globe2,
      tone: 'violet',
      value: formatNumber(s.dns.rows),
      unit: t('retention.stats.rows'),
      detail: t('retention.stats.dnsDetail'),
      days: form.value.dns_days,
      expired: s.dns.expired_rows,
    },
    {
      key: 'audit',
      title: t('retention.stats.audit'),
      icon: FileText,
      tone: 'orange',
      value: formatNumber(s.audit.rows),
      unit: t('retention.stats.rows'),
      detail: t('retention.stats.auditDetail'),
      days: form.value.audit_days,
      expired: s.audit.expired_rows,
    },
  ]
})

onMounted(load)
</script>

<template>
  <div class="mx-auto max-w-[1080px]">
    <PageHeader :eyebrow="t('nav.system')" :title="t('retention.title')" :subtitle="t('retention.subtitle')">
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" :disabled="loading" @click="load">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
        </button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving || loading" @click="save">
          <Save class="h-3.5 w-3.5" :stroke-width="1.8" /> {{ t('common.save') }}
        </button>
      </template>
    </PageHeader>

    <p v-if="error" class="error-banner mb-3">{{ error }}</p>

    <section class="mb-4 grid grid-cols-1 gap-3 min-[320px]:grid-cols-2 lg:grid-cols-4">
      <article v-for="field in fields" :key="field.key" class="card p-4">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[10px] font-medium text-muted">{{ t(field.labelKey) }}</span>
          <span class="flex h-7 w-7 items-center justify-center rounded-xl" :style="toneStyle(field.tone)">
            <component :is="field.icon" class="h-3.5 w-3.5" :stroke-width="1.8" />
          </span>
        </div>
        <div class="mt-3 flex items-baseline gap-1.5">
          <span class="stat-value text-[28px] font-semibold leading-none text-text">{{ form[field.key] }}</span>
          <span class="text-[10px] text-muted">{{ t('dashboard.ca.days') }}</span>
        </div>
      </article>
    </section>

    <section class="mb-4">
      <div class="mb-2 flex flex-wrap items-end justify-between gap-2">
        <h2 class="text-[13px] font-semibold text-text">{{ t('retention.stats.title') }}</h2>
        <span v-if="stats" class="text-[10px] text-muted">
          {{ t('retention.stats.database', { size: formatBytes(stats.database_bytes) }) }}
        </span>
      </div>
      <div v-if="statCards.length" class="grid grid-cols-1 gap-3 min-[420px]:grid-cols-2 xl:grid-cols-4">
        <article v-for="card in statCards" :key="card.key" class="card p-4">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[10px] font-medium text-muted">{{ card.title }}</span>
            <span class="flex h-7 w-7 items-center justify-center rounded-xl" :style="toneStyle(card.tone)">
              <component :is="card.icon" class="h-3.5 w-3.5" :stroke-width="1.8" />
            </span>
          </div>
          <div class="mt-3 flex items-baseline gap-1.5">
            <span class="stat-value text-[24px] font-semibold leading-none text-text">{{ card.value }}</span>
            <span v-if="card.unit" class="text-[10px] text-muted">{{ card.unit }}</span>
          </div>
          <p class="mt-1.5 truncate text-[10px] text-muted">{{ card.detail }}</p>
          <div class="mt-3 flex items-center justify-between gap-2 text-[10px]">
            <span class="pill bg-surface-2 text-muted">
              {{ t('retention.stats.keepDays', { days: card.days }) }}
            </span>
            <span :class="card.expired > 0 ? 'font-medium text-warning' : 'text-muted'">
              {{
                card.expired > 0
                  ? t('retention.stats.pending', { count: formatNumber(card.expired) })
                  : t('retention.stats.clean')
              }}
            </span>
          </div>
        </article>
      </div>
      <p v-else-if="!loading" class="text-[11px] text-muted">{{ t('retention.stats.unavailable') }}</p>
    </section>

    <section class="card p-5">
      <form class="space-y-4" @submit.prevent="save">
        <label class="flex items-start gap-3 rounded-xl border border-line bg-surface-2/40 p-3">
          <input
            v-model="form.enabled"
            type="checkbox"
            class="mt-0.5 h-4 w-4 accent-[var(--accent)]"
            :disabled="loading"
          />
          <span>
            <span class="field-label">{{ t('retention.enabled') }}</span>
            <span class="mt-1 block text-[11px] leading-5 text-muted">{{ t('retention.enabledHint') }}</span>
          </span>
        </label>

        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label v-for="field in fields" :key="field.key" class="block">
            <span class="field-label">{{ t(field.labelKey) }}</span>
            <input v-model.number="form[field.key]" type="number" min="1" max="3650" class="input" :disabled="loading" />
          </label>
          <label class="block">
            <span class="field-label">{{ t('retention.interval') }}</span>
            <input v-model.number="form.interval_secs" type="number" min="60" class="input" :disabled="loading" />
          </label>
        </div>

        <div class="flex gap-3 rounded-xl border border-line bg-surface-2/40 p-3">
          <Clock3 class="mt-0.5 h-4 w-4 shrink-0 text-muted" :stroke-width="1.8" />
          <p class="text-[11px] leading-5 text-muted">{{ t('retention.hint') }}</p>
        </div>

        <div class="flex justify-end border-t border-line pt-4">
          <button type="submit" class="btn btn-primary" :disabled="saving || loading">
            <Save class="h-4 w-4" :stroke-width="1.8" />
            {{ t('common.save') }}
          </button>
        </div>
      </form>
    </section>
  </div>
</template>
