<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { CheckCircle2, Download, KeyRound, Plus, RefreshCw, Trash2, Upload } from '@lucide/vue'

import AppDialog from '../components/AppDialog.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import { ApiError, api, downloadFile, type CaSummary, type HostCertSummary } from '../lib/api'
import { daysUntil, formatDate } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

const { t } = useI18n()
const tab = ref<'ca' | 'host'>('ca')
function sourceLabel(source?: string | null) {
  return source ? t(`certs.${source}`) : '—'
}
const cas = ref<CaSummary[]>([])
const hostCerts = ref<HostCertSummary[]>([])
const certPageSize = ref(10)
const caPage = ref(1)
const hostPage = ref(1)
const loading = ref(true)
const error = ref('')
const saving = ref(false)

const generateOpen = ref(false)
const uploadCaOpen = ref(false)
const hostOpen = ref(false)
const formError = ref('')

const generateForm = ref({
  name: 'Warden Root CA',
  common_name: 'Warden Root CA',
  organization: '',
  key_type: 'ecdsa-p256',
  validity_days: 3650,
  activate: true,
})

const uploadCaForm = ref({
  name: '',
  cert_pem: '',
  key_pem: '',
  chain_pem: '',
  activate: true,
})

const hostForm = ref({
  name: '',
  host: '',
  usage: 'client_facing',
  cert_pem: '',
  key_pem: '',
  chain_pem: '',
})
const caFiles = ref({ cert: '', key: '', chain: '' })
const hostFiles = ref({ cert: '', key: '', chain: '' })

watch(
  [generateForm, uploadCaForm, hostForm],
  () => {
    if (formError.value) formError.value = ''
  },
  { deep: true },
)

const activeCa = computed(() => cas.value.find((ca) => ca.is_active) ?? null)
const caPageCount = computed(() => Math.max(1, Math.ceil(cas.value.length / certPageSize.value)))
const hostPageCount = computed(() => Math.max(1, Math.ceil(hostCerts.value.length / certPageSize.value)))
const pagedCas = computed(() => {
  const start = (caPage.value - 1) * certPageSize.value
  return cas.value.slice(start, start + certPageSize.value)
})
const pagedHostCerts = computed(() => {
  const start = (hostPage.value - 1) * certPageSize.value
  return hostCerts.value.slice(start, start + certPageSize.value)
})

watch(caPageCount, (value) => {
  if (caPage.value > value) caPage.value = value
})
watch(hostPageCount, (value) => {
  if (hostPage.value > value) hostPage.value = value
})

function changeCertPageSize(value: number) {
  certPageSize.value = value
  caPage.value = 1
  hostPage.value = 1
}

const keyTypes = ['ecdsa-p256', 'rsa-2048', 'rsa-4096']

function keyTypeLabel(type?: string | null) {
  if (!type) return '—'
  return type === 'ecdsa-p256' ? 'ECDSA P-256' : type === 'rsa-2048' ? 'RSA 2048' : 'RSA 4096'
}
const usages = [
  { value: 'client_facing', labelKey: 'certs.clientFacing' },
  { value: 'upstream_client', labelKey: 'certs.upstreamClient' },
]

let loadSeq = 0

async function load() {
  const seq = ++loadSeq
  loading.value = true
  error.value = ''
  try {
    const [caRows, hostRows] = await Promise.all([
      api<CaSummary[]>('/api/v1/ca'),
      api<HostCertSummary[]>('/api/v1/host-certs'),
    ])
    if (seq !== loadSeq) return
    cas.value = caRows
    hostCerts.value = hostRows
  } catch (cause) {
    if (seq === loadSeq) {
      error.value = cause instanceof ApiError ? cause.message : t('common.error')
    }
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function flash(message: string) {
  toast.success(message)
}

async function loadPemFile(
  event: Event,
  target: 'ca' | 'host',
  field: 'cert' | 'key' | 'chain',
) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  try {
    const text = await file.text()
    if (target === 'ca') {
      if (field === 'cert') uploadCaForm.value.cert_pem = text
      if (field === 'key') uploadCaForm.value.key_pem = text
      if (field === 'chain') uploadCaForm.value.chain_pem = text
      caFiles.value[field] = file.name
    } else {
      if (field === 'cert') hostForm.value.cert_pem = text
      if (field === 'key') hostForm.value.key_pem = text
      if (field === 'chain') hostForm.value.chain_pem = text
      hostFiles.value[field] = file.name
    }
  } catch {
    formError.value = t('certs.fileReadFailed')
  } finally {
    input.value = ''
  }
}

async function generateCa() {
  if (saving.value) return
  formError.value = ''
  saving.value = true
  try {
    await api('/api/v1/ca/generate', {
      method: 'POST',
      body: JSON.stringify({
        ...generateForm.value,
        organization: generateForm.value.organization.trim() || null,
      }),
    })
    generateOpen.value = false
    flash(t('certs.generate'))
    await load()
  } catch (cause) {
    formError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function uploadCa() {
  if (saving.value) return
  formError.value = ''
  if (!uploadCaForm.value.cert_pem.trim()) {
    formError.value = t('certs.certFileRequired')
    return
  }
  saving.value = true
  try {
    await api('/api/v1/ca/upload', {
      method: 'POST',
      body: JSON.stringify({
        name: uploadCaForm.value.name.trim() || null,
        cert_pem: uploadCaForm.value.cert_pem,
        key_pem: uploadCaForm.value.key_pem.trim() || null,
        chain_pem: uploadCaForm.value.chain_pem.trim() || null,
        activate: uploadCaForm.value.activate,
      }),
    })
    uploadCaOpen.value = false
    uploadCaForm.value = { name: '', cert_pem: '', key_pem: '', chain_pem: '', activate: true }
    caFiles.value = { cert: '', key: '', chain: '' }
    flash(t('common.upload'))
    await load()
  } catch (cause) {
    formError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function activate(ca: CaSummary) {
  try {
    await api(`/api/v1/ca/${ca.id}/activate`, { method: 'POST' })
    toast.success(t('common.saved'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function uploadHostCert() {
  if (saving.value) return
  formError.value = ''
  if (!hostForm.value.cert_pem.trim() || !hostForm.value.key_pem.trim()) {
    formError.value = t('certs.certKeyRequired')
    return
  }
  saving.value = true
  try {
    await api('/api/v1/host-certs', {
      method: 'POST',
      body: JSON.stringify({
        name: hostForm.value.name.trim() || null,
        host: hostForm.value.host.trim(),
        usage: hostForm.value.usage,
        cert_pem: hostForm.value.cert_pem,
        key_pem: hostForm.value.key_pem,
        chain_pem: hostForm.value.chain_pem.trim() || null,
      }),
    })
    hostOpen.value = false
    hostForm.value = {
      name: '',
      host: '',
      usage: 'client_facing',
      cert_pem: '',
      key_pem: '',
      chain_pem: '',
    }
    hostFiles.value = { cert: '', key: '', chain: '' }
    flash(t('common.upload'))
    await load()
  } catch (cause) {
    formError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function toggleHostCert(row: HostCertSummary) {
  try {
    await api(`/api/v1/host-certs/${row.id}/enabled`, {
      method: 'POST',
      body: JSON.stringify({ enabled: !row.enabled }),
    })
    toast.success(t('common.saved'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function removeHostCert(row: HostCertSummary) {
  if (!window.confirm(t('certs.deleteConfirm'))) return
  try {
    await api(`/api/v1/host-certs/${row.id}`, { method: 'DELETE' })
    toast.success(t('certs.deleted'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function downloadCa(format: 'pem' | 'der', chain = false) {
  try {
    await downloadFile(
      `/api/v1/ca/active/download?format=${format}${chain ? '&chain=true' : ''}`,
      `warden-ca${chain ? '-chain' : ''}.${format}`,
    )
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function removeCa(row: CaSummary) {
  if (row.is_active) return
  if (!window.confirm(t('certs.deleteCaConfirm'))) return
  try {
    await api(`/api/v1/ca/${row.id}`, { method: 'DELETE' })
    toast.success(t('certs.caDeleted'))
    await load()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

function usageLabel(usage: string) {
  return usage === 'upstream_client' ? t('certs.upstreamClient') : t('certs.clientFacing')
}

function usageStyle(usage: string) {
  return usage === 'upstream_client'
    ? { background: 'var(--violet-soft)', color: 'var(--violet)' }
    : { background: 'var(--teal-soft)', color: 'var(--teal)' }
}

function openHostDialog() {
  formError.value = ''
  hostFiles.value = { cert: '', key: '', chain: '' }
  hostOpen.value = true
}

function openGenerate() {
  formError.value = ''
  generateOpen.value = true
}

function openUploadCa() {
  formError.value = ''
  caFiles.value = { cert: '', key: '', chain: '' }
  uploadCaOpen.value = true
}

onMounted(load)
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-1 rounded-xl bg-surface-2 p-1">
          <button type="button" class="tab-btn" :class="{ active: tab === 'ca' }" @click="tab = 'ca'">
            {{ t('certs.caTitle') }} ({{ cas.length }})
          </button>
          <button type="button" class="tab-btn" :class="{ active: tab === 'host' }" @click="tab = 'host'">
            {{ t('certs.hostCerts') }} ({{ hostCerts.length }})
          </button>
        </div>
        <div class="ml-auto flex flex-wrap items-center gap-2">
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 p-0" :disabled="loading" :aria-label="t('common.refresh')" :title="t('common.refresh')" @click="load">
            <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
          </button>
          <template v-if="tab === 'ca'">
            <template v-if="activeCa">
              <button type="button" class="btn btn-ghost btn-sm" @click="downloadCa('pem')">
                <Download class="h-3.5 w-3.5" :stroke-width="1.8" /> {{ t('certs.downloadPem') }}
              </button>
              <button type="button" class="btn btn-ghost btn-sm" @click="downloadCa('der')">
                <Download class="h-3.5 w-3.5" :stroke-width="1.8" /> {{ t('certs.downloadDer') }}
              </button>
              <button type="button" class="btn btn-ghost btn-sm" @click="downloadCa('pem', true)">
                <Download class="h-3.5 w-3.5" :stroke-width="1.8" /> {{ t('certs.downloadChain') }}
              </button>
            </template>
            <button type="button" class="btn btn-ghost btn-sm" @click="openUploadCa">
              <Upload class="h-3.5 w-3.5" :stroke-width="1.8" /> {{ t('certs.upload') }}
            </button>
            <button type="button" class="btn btn-primary btn-sm" @click="openGenerate">
              <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('certs.generate') }}
            </button>
          </template>
          <button v-else type="button" class="btn btn-primary btn-sm" @click="openHostDialog">
            <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('certs.addHostCert') }}
          </button>
        </div>
      </div>
    </section>

    <p v-if="error" class="error-banner flex items-center justify-between gap-3">
      <span>{{ error }}</span>
      <button type="button" class="font-semibold underline" @click="load">{{ t('common.retry') }}</button>
    </p>

    <section v-if="tab === 'ca'" class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="scroll-thin min-h-0 flex-1 overflow-y-auto p-4 sm:p-5">
        <div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <article
            v-for="ca in pagedCas"
            :key="ca.id"
            class="rounded-2xl border p-4"
            :style="{ borderColor: ca.is_active ? 'color-mix(in srgb, var(--accent) 45%, var(--border))' : 'var(--border)' }"
          >
            <div class="flex items-start gap-3">
              <span
                class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
                :style="{
                  background: ca.is_active ? 'var(--accent)' : 'var(--surface-2)',
                  color: ca.is_active ? '#fff' : 'var(--muted)',
                }"
              >
                <KeyRound class="h-4 w-4" :stroke-width="1.8" />
              </span>
              <div class="min-w-0 flex-1">
                <div class="flex flex-wrap items-center gap-2">
                  <h3 class="truncate text-[13px] font-semibold text-text" :title="ca.name">{{ ca.name }}</h3>
                  <span v-if="ca.is_active" class="pill" style="background: var(--teal-soft); color: var(--teal)">
                    <CheckCircle2 class="h-3 w-3" :stroke-width="2" /> {{ t('certs.active') }}
                  </span>
                  <span v-else class="pill bg-surface-2 text-muted">{{ t('certs.inactive') }}</span>
                </div>
                <p class="mt-1 font-mono text-[10px] text-muted">{{ keyTypeLabel(ca.key_type) }} · {{ sourceLabel(ca.source) }}</p>
              </div>
              <div class="flex shrink-0 items-center gap-1">
                <button
                  v-if="!ca.is_active"
                  type="button"
                  class="btn btn-ghost btn-sm h-7"
                  :disabled="!ca.has_private_key"
                  @click="activate(ca)"
                >
                  {{ t('certs.activate') }}
                </button>
                <button
                  type="button"
                  class="icon-btn h-7 w-7 disabled:opacity-40"
                  :disabled="ca.is_active"
                  :title="ca.is_active ? t('certs.cannotDeleteActive') : t('common.delete')"
                  :aria-label="ca.is_active ? t('certs.cannotDeleteActive') : t('common.delete')"
                  @click="removeCa(ca)"
                >
                  <Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" />
                </button>
              </div>
            </div>

            <div class="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 text-[10px] text-muted">
              <span>{{ t('certs.expires') }}: <span class="font-mono text-text">{{ formatDate(ca.not_after) }}</span></span>
              <span>{{ daysUntil(ca.not_after) }} {{ t('dashboard.ca.days') }}</span>
              <span>{{ t('certs.privateKey') }}: <span class="text-text">{{ ca.has_private_key ? t('common.yes') : t('common.no') }}</span></span>
              <span>{{ t('certs.source') }}: <span class="text-text">{{ sourceLabel(ca.source) }}</span></span>
            </div>
          </article>
        </div>

        <EmptyState v-if="!loading && !cas.length" :title="t('certs.caEmpty')" />
      </div>
      <div v-if="pagedCas.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="caPage"
          :count="pagedCas.length"
          :has-prev="caPage > 1"
          :has-next="caPage < caPageCount"
          :page-size="certPageSize"
          :loading="loading"
          @prev="caPage -= 1"
          @next="caPage += 1"
          @update:page-size="changeCertPageSize"
        />
      </div>
    </section>

    <section v-else class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: minmax(0, 220px) 110px minmax(0, 1fr) 160px 112px">
        <span>{{ t('certs.host') }}</span>
        <span>{{ t('certs.usage') }}</span>
        <span>{{ t('certs.name') }}</span>
        <span>{{ t('certs.expires') }}</span>
        <span class="text-right">{{ t('common.actions') }}</span>
      </div>

      <div class="scroll-thin min-h-0 flex-1 overflow-y-auto">
        <ul class="divide-y divide-line xl:hidden">
          <li v-for="row in pagedHostCerts" :key="row.id" class="flex h-[46px] items-center gap-2 px-3">
            <button
              type="button"
              role="switch"
              class="relative h-5 w-9 shrink-0 rounded-full transition"
              :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
              :aria-checked="row.enabled"
              :title="row.enabled ? t('certs.disableCert') : t('certs.enableCert')"
              :aria-label="row.enabled ? t('certs.disableCert') : t('certs.enableCert')"
              @click="toggleHostCert(row)"
            >
              <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
            </button>
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1.5">
                <span class="min-w-0 truncate font-mono text-[11.5px] text-text" :title="row.host">{{ row.host }}</span>
                <span class="pill shrink-0 text-[9px]" :style="usageStyle(row.usage)">{{ usageLabel(row.usage) }}</span>
              </div>
              <div class="mt-0.5 flex items-center gap-1.5 font-mono text-[9px] text-muted">
                <span class="truncate">{{ row.name }}</span>
                <span>·</span>
                <span class="shrink-0">{{ formatDate(row.not_after) }}</span>
              </div>
            </div>
            <button type="button" class="icon-btn h-7 w-7 shrink-0" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeHostCert(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
          </li>
        </ul>

        <div class="hidden xl:block">
          <div
            v-for="row in pagedHostCerts"
            :key="row.id"
            class="grid h-[38px] items-center gap-2 border-b border-line/30 px-4"
            style="grid-template-columns: minmax(0, 220px) 110px minmax(0, 1fr) 160px 112px"
          >
            <div class="truncate font-mono text-[11.5px] text-text" :title="row.host">{{ row.host }}</div>
            <div><span class="pill" :style="usageStyle(row.usage)">{{ usageLabel(row.usage) }}</span></div>
            <div class="truncate text-[10px] text-muted" :title="row.name">{{ row.name }}</div>
            <div class="font-mono text-[10px] text-muted">{{ formatDate(row.not_after) }} · {{ daysUntil(row.not_after) }} {{ t('dashboard.ca.days') }}</div>
            <div class="flex items-center justify-end gap-1">
              <button
                type="button"
                role="switch"
                class="relative h-5 w-9 shrink-0 rounded-full transition"
                :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
                :aria-checked="row.enabled"
                :title="row.enabled ? t('certs.disableCert') : t('certs.enableCert')"
                :aria-label="row.enabled ? t('certs.disableCert') : t('certs.enableCert')"
                @click="toggleHostCert(row)"
              >
                <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
              </button>
              <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removeHostCert(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
            </div>
          </div>
        </div>

        <EmptyState v-if="!loading && !hostCerts.length" :title="t('certs.noHostCerts')" :body="t('certs.hostHint')" />
      </div>
      <div v-if="pagedHostCerts.length" class="shrink-0 px-4 pb-3">
        <PaginationBar
          :page="hostPage"
          :count="pagedHostCerts.length"
          :has-prev="hostPage > 1"
          :has-next="hostPage < hostPageCount"
          :page-size="certPageSize"
          :loading="loading"
          @prev="hostPage -= 1"
          @next="hostPage += 1"
          @update:page-size="changeCertPageSize"
        />
      </div>
    </section>

    <AppDialog
      :open="generateOpen"
      :title="t('certs.generate')"
      :subtitle="t('certs.caSubtitle')"
      :error="formError"
      @close="generateOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="generateOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="generateCa">
          {{ saving ? t('common.saving') : t('common.create') }}
        </button>
      </template>
      <form class="space-y-3" @submit.prevent="generateCa">
        <label class="block">
          <span class="field-label">{{ t('certs.name') }}</span>
          <input v-model="generateForm.name" class="input" required />
        </label>
        <label class="block">
          <span class="field-label">{{ t('certs.commonName') }}</span>
          <input v-model="generateForm.common_name" class="input" required />
        </label>
        <label class="block">
          <span class="field-label">{{ t('certs.organization') }}</span>
          <input v-model="generateForm.organization" class="input" />
        </label>
        <div class="grid grid-cols-2 gap-3">
          <label class="block">
            <span class="field-label">{{ t('certs.algorithm') }}</span>
            <select v-model="generateForm.key_type" class="select">
              <option v-for="type in keyTypes" :key="type" :value="type">{{ keyTypeLabel(type) }}</option>
            </select>
          </label>
          <label class="block">
            <span class="field-label">{{ t('certs.validityDays') }}</span>
            <input v-model.number="generateForm.validity_days" type="number" min="1" class="input" />
          </label>
        </div>
        <label class="inline-flex items-center gap-2 text-[11px] text-text">
          <input v-model="generateForm.activate" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
          {{ t('certs.activate') }}
        </label>
      </form>
    </AppDialog>

    <AppDialog
      :open="uploadCaOpen"
      :title="t('certs.upload')"
      :subtitle="t('certs.caSubtitle')"
      :error="formError"
      wide
      @close="uploadCaOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="uploadCaOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="uploadCa">
          {{ saving ? t('common.saving') : t('common.upload') }}
        </button>
      </template>
      <form class="space-y-3" @submit.prevent="uploadCa">
        <label class="block">
          <span class="field-label">{{ t('certs.name') }}</span>
          <input v-model="uploadCaForm.name" class="input" />
        </label>
        <div class="space-y-2">
          <span class="field-label">{{ t('certs.certPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ caFiles.cert || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.crt,.cer,.txt" @change="loadPemFile($event, 'ca', 'cert')" />
          </label>
          <span class="field-label">{{ t('certs.keyPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ caFiles.key || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.key,.txt" @change="loadPemFile($event, 'ca', 'key')" />
          </label>
          <span class="field-label">{{ t('certs.chainPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ caFiles.chain || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.crt,.cer,.txt" @change="loadPemFile($event, 'ca', 'chain')" />
          </label>
        </div>
        <label class="inline-flex items-center gap-2 text-[11px] text-text">
          <input v-model="uploadCaForm.activate" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
          {{ t('certs.activate') }}
        </label>
      </form>
    </AppDialog>

    <AppDialog
      :open="hostOpen"
      :title="t('certs.addHostCert')"
      :subtitle="t('certs.hostHint')"
      :error="formError"
      wide
      @close="hostOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="hostOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="uploadHostCert">
          {{ saving ? t('common.saving') : t('common.upload') }}
        </button>
      </template>
      <form class="space-y-3" @submit.prevent="uploadHostCert">
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label class="block">
            <span class="field-label">{{ t('certs.host') }}</span>
            <input v-model="hostForm.host" class="input font-mono" placeholder="api.example.com" required />
          </label>
          <label class="block">
            <span class="field-label">{{ t('certs.usage') }}</span>
            <select v-model="hostForm.usage" class="select">
              <option v-for="usage in usages" :key="usage.value" :value="usage.value">{{ t(usage.labelKey) }}</option>
            </select>
          </label>
          <label class="block sm:col-span-2">
            <span class="field-label">{{ t('certs.name') }}</span>
            <input v-model="hostForm.name" class="input" />
          </label>
        </div>
        <div class="space-y-2">
          <span class="field-label">{{ t('certs.certPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ hostFiles.cert || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.crt,.cer,.txt" @change="loadPemFile($event, 'host', 'cert')" />
          </label>
          <span class="field-label">{{ t('certs.keyPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ hostFiles.key || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.key,.txt" @change="loadPemFile($event, 'host', 'key')" />
          </label>
          <span class="field-label">{{ t('certs.chainPem') }}</span>
          <label class="btn btn-ghost w-full cursor-pointer justify-start">
            <Upload class="h-3.5 w-3.5" :stroke-width="1.8" />
            {{ hostFiles.chain || t('certs.chooseFile') }}
            <input type="file" class="hidden" accept=".pem,.crt,.cer,.txt" @change="loadPemFile($event, 'host', 'chain')" />
          </label>
        </div>
      </form>
    </AppDialog>
  </div>
</template>
