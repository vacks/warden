<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RefreshCw, Save, ShieldCheck } from '@lucide/vue'

import PageHeader from '../components/PageHeader.vue'
import { ApiError, api, type SettingsResponse } from '../lib/api'
import { formatBytes } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

const { t } = useI18n()
const settings = ref<SettingsResponse | null>(null)
const escape = ref('normal')
const loading = ref(true)
const error = ref('')
const savingEscape = ref(false)
const savingSystem = ref(false)
const settingsLoaded = ref(false)
const restartRequired = ref(false)
const runningMode = ref<string | null>(null)
interface SystemForm {
  deployment_mode: string
  proxy_answer_ip: string
  egress_ip: string
  capture_max_bytes: number
  binary_capture_max_bytes: number
  binary_prefix_bytes: number
  binary_full_capture_types: string
  inspect_max_bytes: number
  rewrite_max_bytes: number
  stream_capture_max_bytes: number
  stream_preview_bytes: number
  preview_bytes: number
  max_decoded_bytes: number
  max_compression_ratio: number
  buffer_budget_bytes: number
  daily_quota_bytes: number
  session_days: number
  cookie_secure: boolean
}
type SystemFormResponse = Omit<SystemForm, 'binary_full_capture_types'> & {
  binary_full_capture_types: string[]
}
const systemForm = ref<SystemForm>({
  deployment_mode: 'on_demand_proxy',
  proxy_answer_ip: '',
  egress_ip: '',
  capture_max_bytes: 8 * 1024 * 1024,
  binary_capture_max_bytes: 0,
  binary_prefix_bytes: 4 * 1024,
  binary_full_capture_types: '',
  inspect_max_bytes: 2 * 1024 * 1024,
  rewrite_max_bytes: 2 * 1024 * 1024,
  stream_capture_max_bytes: 8 * 1024 * 1024,
  stream_preview_bytes: 256 * 1024,
  preview_bytes: 64 * 1024,
  max_decoded_bytes: 16 * 1024 * 1024,
  max_compression_ratio: 100,
  buffer_budget_bytes: 256 * 1024 * 1024,
  daily_quota_bytes: 20 * 1024 * 1024 * 1024,
  session_days: 30,
  cookie_secure: false,
})
const egressChecking = ref(false)
const egressResult = ref('')

const endpoints = computed(() => Object.entries(settings.value?.servers ?? {}))
const escapeOptions = ['normal', 'direct', 'relay']
const runningModeLabel = computed(() => {
  if (runningMode.value === 'unified_egress') return t('settings.modeUnified')
  if (runningMode.value === 'on_demand_proxy') return t('settings.modeOnDemand')
  return '—'
})

function escapeLabel(mode: string) {
  return t(`settings.escapeMode.${mode}`)
}

async function load() {
  loading.value = true
  error.value = ''
  settingsLoaded.value = false
  try {
    const [config, escapeInfo, systemInfo] = await Promise.all([
      api<SettingsResponse>('/api/v1/settings'),
      api<{ mode: string }>('/api/v1/system/escape'),
      api<{ mode?: string }>('/api/v1/system/info'),
    ])
    settings.value = config
    escape.value = escapeInfo.mode
    runningMode.value = systemInfo.mode ?? null
    restartRequired.value = Boolean(config.restart_required)
    settingsLoaded.value = true
    systemForm.value = {
      deployment_mode: config.deployment.mode,
      proxy_answer_ip: config.deployment.proxy_answer_ip || '',
      egress_ip: config.deployment.egress_ip || '',
      capture_max_bytes: config.capture.capture_max_bytes,
      binary_capture_max_bytes: config.capture.binary_capture_max_bytes ?? 0,
      binary_prefix_bytes: config.capture.binary_prefix_bytes ?? 4 * 1024,
      binary_full_capture_types: (config.capture.binary_full_capture_types ?? []).join(', '),
      inspect_max_bytes: config.capture.inspect_max_bytes,
      rewrite_max_bytes: config.capture.rewrite_max_bytes,
      stream_capture_max_bytes: config.capture.stream_capture_max_bytes,
      stream_preview_bytes: config.capture.stream_preview_bytes,
      preview_bytes: config.capture.preview_bytes,
      max_decoded_bytes: config.capture.max_decoded_bytes,
      max_compression_ratio: config.capture.max_compression_ratio,
      buffer_budget_bytes: config.capture.buffer_budget_bytes,
      daily_quota_bytes: config.capture.daily_quota_bytes,
      session_days: config.auth.session_days,
      cookie_secure: config.auth.cookie_secure,
    }
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    loading.value = false
  }
}

async function applyEscape() {
  if (savingEscape.value || !settingsLoaded.value) return
  savingEscape.value = true
  try {
    const result = await api<{ mode: string }>('/api/v1/system/escape', {
      method: 'POST',
      body: JSON.stringify({ mode: escape.value }),
    })
    escape.value = result.mode
    toast.success(t('settings.escapeSaved'))
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  } finally {
    savingEscape.value = false
  }
}

async function saveSystem() {
  if (savingSystem.value || !settingsLoaded.value) return
  savingSystem.value = true
  try {
    const payload = {
      ...systemForm.value,
      binary_full_capture_types: systemForm.value.binary_full_capture_types
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean),
    }
    const result = await api<{ settings: SystemFormResponse; restart_required: boolean }>(
      '/api/v1/settings/system',
      { method: 'PUT', body: JSON.stringify(payload) },
    )
    systemForm.value = {
      ...result.settings,
      binary_full_capture_types: (result.settings.binary_full_capture_types ?? []).join(', '),
    }
    restartRequired.value = result.restart_required
    if (settings.value) {
      settings.value.deployment = {
        mode: result.settings.deployment_mode,
        proxy_answer_ip: result.settings.proxy_answer_ip || null,
        egress_ip: result.settings.egress_ip || null,
      }
      settings.value.capture.capture_max_bytes = result.settings.capture_max_bytes
      settings.value.capture.binary_capture_max_bytes = result.settings.binary_capture_max_bytes
      settings.value.capture.binary_prefix_bytes = result.settings.binary_prefix_bytes
      settings.value.capture.binary_full_capture_types =
        result.settings.binary_full_capture_types ?? []
      settings.value.capture.inspect_max_bytes = result.settings.inspect_max_bytes
      settings.value.capture.rewrite_max_bytes = result.settings.rewrite_max_bytes
      settings.value.capture.stream_capture_max_bytes = result.settings.stream_capture_max_bytes
      settings.value.capture.stream_preview_bytes = result.settings.stream_preview_bytes
      settings.value.capture.preview_bytes = result.settings.preview_bytes
      settings.value.capture.max_decoded_bytes = result.settings.max_decoded_bytes
      settings.value.capture.max_compression_ratio = result.settings.max_compression_ratio
      settings.value.capture.buffer_budget_bytes = result.settings.buffer_budget_bytes
      settings.value.capture.daily_quota_bytes = result.settings.daily_quota_bytes
      settings.value.auth = {
        session_days: result.settings.session_days,
        cookie_secure: result.settings.cookie_secure,
      }
    }
    toast.success(
      result.restart_required ? t('settings.systemSavedRestart') : t('settings.systemSaved'),
    )
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  } finally {
    savingSystem.value = false
  }
}

function egressErrorText(error?: string | null): string {
  if (!error) return t('settings.egressFailed')
  if (error === 'no egress_ip configured') return t('settings.egressNoIp')
  if (error === 'connect timed out') return t('settings.egressTimeout')
  if (error === 'egress IP and target address families differ') return t('settings.egressFamily')
  if (error.startsWith('cannot bind egress IP:')) return t('settings.egressBindFailed')
  if (error.startsWith('cannot create socket:')) return t('settings.egressSocketFailed')
  return t('settings.egressFailed')
}

async function checkEgress() {
  egressChecking.value = true
  egressResult.value = ''
  try {
    const egressIp = systemForm.value.egress_ip.trim()
    const query = egressIp ? `?egress_ip=${encodeURIComponent(egressIp)}` : ''
    const result = await api<{
      configured_egress_ip?: string | null
      target?: string | null
      ok: boolean
      local_addr?: string | null
      error?: string | null
    }>(`/api/v1/system/egress-check${query}`)
    egressResult.value = result.ok
      ? `OK · ${result.local_addr}${result.target ? ` · ${result.target}` : ''}`
      : egressErrorText(result.error)
  } catch (cause) {
    egressResult.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    egressChecking.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="mx-auto max-w-[1320px]">
    <PageHeader :eyebrow="t('nav.system')" :title="t('settings.title')" :subtitle="t('settings.subtitle')">
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" :disabled="loading" @click="load">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
          {{ t('common.refresh') }}
        </button>
      </template>
    </PageHeader>

    <p v-if="error" class="error-banner mb-3 flex items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load">{{ t('common.retry') }}</button>
    </p>

      <section class="card p-5 sm:p-6">
        <header class="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 class="text-[15px] font-semibold text-text">{{ t('settings.system') }}</h2>
            <p class="mt-1 text-[11px] text-muted">{{ t('settings.systemHint') }}</p>
          </div>
          <span class="pill bg-surface-2 text-muted">v{{ settings?.version ?? '—' }}</span>
        </header>

        <p v-if="restartRequired" class="warning-banner mt-4">{{ t('settings.restartRequired') }}</p>

        <form class="mt-5 space-y-4" @submit.prevent="saveSystem">
          <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
            <label class="block">
              <span class="field-label">{{ t('settings.deploymentMode') }}</span>
              <select v-model="systemForm.deployment_mode" class="select">
                <option value="on_demand_proxy">{{ t('settings.modeOnDemand') }}</option>
                <option value="unified_egress">{{ t('settings.modeUnified') }}</option>
              </select>
              <span class="mt-1 block text-[10px] text-muted">
                {{ t('settings.runningMode') }}: {{ runningModeLabel }}
                <template v-if="restartRequired"> · {{ t('settings.pendingRestart') }}</template>
              </span>
            </label>
            <label class="block">
              <span class="field-label">{{ t('settings.proxyAnswerIp') }}</span>
              <input v-model="systemForm.proxy_answer_ip" class="input font-mono" :placeholder="t('settings.optional')" />
            </label>
            <label class="block sm:col-span-2 xl:col-span-1">
              <span class="field-label">{{ t('settings.egressIp') }}</span>
              <input v-model="systemForm.egress_ip" class="input font-mono" :placeholder="t('settings.optional')" />
              <button type="button" class="mt-2 text-[10px] font-medium text-accent-strong" :disabled="egressChecking" @click="checkEgress">
                {{ egressChecking ? t('common.loading') : t('settings.checkEgress') }}
              </button>
              <p v-if="egressResult" class="mt-1 break-all font-mono text-[9px] text-muted">{{ egressResult }}</p>
            </label>
          </div>
          <div class="flex justify-end border-t border-line pt-4">
            <button type="submit" class="btn btn-primary" :disabled="savingSystem || !settingsLoaded">
              <Save class="h-4 w-4" :stroke-width="1.8" />
              {{ savingSystem ? t('common.saving') : t('common.save') }}
            </button>
          </div>
        </form>
      </section>

    <div class="mt-4 grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
      <div class="order-1 space-y-4 xl:order-2">
      <section class="card p-5">
          <header class="flex items-center gap-3">
            <span class="flex h-9 w-9 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
              <ShieldCheck class="h-4 w-4" :stroke-width="1.8" />
            </span>
            <div>
              <h2 class="text-[14px] font-semibold text-text">{{ t('settings.escape') }}</h2>
              <p class="mt-0.5 text-[10px] text-muted">{{ t('settings.escapeHint') }}</p>
            </div>
          </header>
          <div class="mt-4 space-y-2">
            <select v-model="escape" class="select">
              <option v-for="mode in escapeOptions" :key="mode" :value="mode">{{ escapeLabel(mode) }}</option>
            </select>
            <button type="button" class="btn btn-primary w-full" :disabled="savingEscape || !settingsLoaded" @click="applyEscape">
              <Save class="h-4 w-4" :stroke-width="1.8" /> {{ t('settings.setEscape') }}
            </button>
          </div>
          <div class="mt-3 flex items-center gap-2 text-[10px] text-muted">
            <span class="pulse-dot"></span>
            {{ escapeLabel(escape) }}
          </div>
        </section>

    <section class="card p-5">
          <header>
            <h2 class="text-[14px] font-semibold text-text">{{ t('settings.endpoints') }}</h2>
            <p class="mt-0.5 text-[10px] leading-4 text-muted">{{ t('settings.readOnlyHint') }}</p>
          </header>
          <div class="mt-3 space-y-2">
            <div v-for="[key, value] in endpoints" :key="key" class="flex items-center justify-between gap-3 rounded-lg border border-line bg-surface-2/35 px-3 py-2">
              <span class="text-[9px] uppercase tracking-[0.08em] text-muted">{{ key.replaceAll('_', ' ') }}</span>
              <span class="font-mono text-[10.5px] text-text">{{ value }}</span>
            </div>
          </div>
        </section>
      </div>

    <section class="card p-5 sm:p-6 order-2 xl:order-1 xl:col-span-2">
      <header class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 class="text-[15px] font-semibold text-text">{{ t('settings.capture') }}</h2>
          <p class="mt-1 text-[11px] text-muted">{{ t('settings.captureHint') }}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" :disabled="savingSystem || !settingsLoaded" @click="saveSystem">
          <Save class="h-3.5 w-3.5" :stroke-width="1.8" />
          {{ savingSystem ? t('common.saving') : t('common.save') }}
        </button>
      </header>

      <form class="mt-5 space-y-6" @submit.prevent="saveSystem">
        <div>
          <p class="text-[10px] font-semibold uppercase tracking-[0.12em] text-muted">{{ t('settings.captureBodies') }}</p>
          <div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.captureMax') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.capture_max_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.capture_max_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.binaryCaptureMax') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">
                  {{ systemForm.binary_capture_max_bytes ? formatBytes(systemForm.binary_capture_max_bytes) : t('settings.unlimited') }}
                </span>
              </span>
              <input v-model.number="systemForm.binary_capture_max_bytes" type="number" min="0" class="input font-mono" />
              <span class="mt-1 block text-[10px] leading-4 text-muted">{{ t('settings.binaryCaptureHint') }}</span>
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.binaryPrefix') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">
                  {{ systemForm.binary_prefix_bytes ? formatBytes(systemForm.binary_prefix_bytes) : t('settings.metadataOnly') }}
                </span>
              </span>
              <input v-model.number="systemForm.binary_prefix_bytes" type="number" min="0" class="input font-mono" />
              <span class="mt-1 block text-[10px] leading-4 text-muted">{{ t('settings.binaryPrefixHint') }}</span>
            </label>
            <label class="block sm:col-span-2 lg:col-span-3">
              <span class="field-label">{{ t('settings.binaryFullTypes') }}</span>
              <input v-model="systemForm.binary_full_capture_types" type="text" class="input font-mono" :placeholder="t('settings.binaryFullTypesPlaceholder')" />
              <span class="mt-1 block text-[10px] leading-4 text-muted">{{ t('settings.binaryFullTypesHint') }}</span>
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.inspectMax') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.inspect_max_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.inspect_max_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.rewriteMax') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.rewrite_max_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.rewrite_max_bytes" type="number" min="1" class="input font-mono" />
            </label>
          </div>
        </div>

        <div class="border-t border-line pt-5">
          <p class="text-[10px] font-semibold uppercase tracking-[0.12em] text-muted">{{ t('settings.capturePreview') }}</p>
          <div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.streamCaptureMax') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.stream_capture_max_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.stream_capture_max_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.previewBytes') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.preview_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.preview_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.streamPreviewBytes') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.stream_preview_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.stream_preview_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.maxDecoded') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.max_decoded_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.max_decoded_bytes" type="number" min="1" class="input font-mono" />
            </label>
          </div>
        </div>

        <div class="border-t border-line pt-5">
          <p class="text-[10px] font-semibold uppercase tracking-[0.12em] text-muted">{{ t('settings.captureLimits') }}</p>
          <div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <label class="block">
              <span class="field-label">{{ t('settings.maxRatio') }}</span>
              <input v-model.number="systemForm.max_compression_ratio" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.bufferBudget') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">{{ formatBytes(systemForm.buffer_budget_bytes) }}</span>
              </span>
              <input v-model.number="systemForm.buffer_budget_bytes" type="number" min="1" class="input font-mono" />
            </label>
            <label class="block">
              <span class="field-label flex items-center justify-between gap-2">
                <span>{{ t('settings.dailyQuota') }}</span>
                <span class="font-mono text-[9px] font-normal normal-case tracking-normal text-muted">
                  {{ systemForm.daily_quota_bytes ? formatBytes(systemForm.daily_quota_bytes) : t('settings.unlimited') }}
                </span>
              </span>
              <input v-model.number="systemForm.daily_quota_bytes" type="number" min="0" class="input font-mono" />
            </label>
          </div>
        </div>
      </form>
    </section>
    </div>
  </div>
</template>
