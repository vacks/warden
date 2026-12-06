<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Archive, Clock3, Database, FileText, Globe2, RefreshCw, Save } from '@lucide/vue'

import { ApiError, api, type RetentionSettings } from '../lib/api'
import { formatBytes, formatNumber } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

interface RetentionStats {
  database_bytes: number
  approximate: boolean
  metadata: {
    transactions: number
    connections: number
    details: number
    bytes: number
  }
  body: {
    rows: number
    bytes: number
    disk_bytes: number
    streams: number
    messages: number
  }
  dns: { rows: number; bytes: number }
  audit: { rows: number; bytes: number }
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
      extra: formatBytes(s.metadata.bytes),
    },
    {
      key: 'body',
      title: t('retention.stats.body'),
      icon: Archive,
      tone: 'teal',
      value: formatBytes(s.body.disk_bytes),
      unit: '',
      detail: t('retention.stats.bodyDetail', {
        rows: formatNumber(s.body.rows),
        streams: formatNumber(s.body.streams),
        messages: formatNumber(s.body.messages),
      }),
      days: form.value.body_days,
      extra: t('retention.stats.dbShort', { size: formatBytes(s.body.bytes) }),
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
      extra: formatBytes(s.dns.bytes),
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
      extra: formatBytes(s.audit.bytes),
    },
  ]
})

onMounted(load)
</script>

<template>
  <div class="mx-auto max-w-[1080px]">
    <p v-if="error" class="error-banner mb-3">{{ error }}</p>

    <section class="mb-4">
      <div v-if="stats" class="mb-2 flex justify-end gap-1.5 text-[10px] text-muted">
        <span v-if="stats.approximate">{{ t('retention.stats.approximate') }}</span>
        <span v-if="stats.approximate">·</span>
        <span>{{ t('retention.stats.database', { size: formatBytes(stats.database_bytes) }) }}</span>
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
            <span class="text-muted">{{ card.extra }}</span>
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
