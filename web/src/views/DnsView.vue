<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Filter, Pencil, Plus, RefreshCw, RotateCcw, Search, Trash2 } from '@lucide/vue'

import AppDialog from '../components/AppDialog.vue'
import EmptyState from '../components/EmptyState.vue'
import PaginationBar from '../components/PaginationBar.vue'
import { ApiError, api, type DnsPolicy, type DnsSettings } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { randomKey } from '../lib/random'
import { dnsActionStyle } from '../lib/ui'
import { toast } from '../lib/toast'

type UpstreamKind = 'udp' | 'tcp' | 'doh' | 'dot'
interface UpstreamRow {
  key: string
  kind: UpstreamKind
  value: string
}

const { t } = useI18n()
const tab = ref<'policies' | 'upstream'>('policies')
const policies = ref<DnsPolicy[]>([])
const loading = ref(true)
const policyFilters = ref({ q: '', action: '', enabled: '' })
const policyPage = ref(1)
const policyPageSize = ref(20)

const dialogOpen = ref(false)
const editing = ref<DnsPolicy | null>(null)
const saving = ref(false)
const formError = ref('')
const qtypeOptions = ['A', 'AAAA', 'HTTPS', 'CNAME', 'TXT', 'MX', 'SRV', 'ANY']
const dnsActions = ['proxy', 'direct', 'block', 'redirect', 'forward']

function dnsActionLabel(action: string) {
  return t(`dns.action.${action}`)
}

function policyActionLabel(row: DnsPolicy) {
  const audit = row.audit === false ? t('common.auditOff') : t('common.auditOn')
  return `${dnsActionLabel(row.action)}[${audit}]`
}
const form = ref({
  name: '',
  enabled: true,
  audit: true,
  priority: 1000,
  action: 'proxy',
  domains: '',
  clientCidrs: '',
  qtypes: [] as string[],
  redirectIp: '',
})
let extraMatch: Record<string, unknown> = {}
let extraParams: Record<string, unknown> = {}

watch(
  form,
  () => {
    if (formError.value) formError.value = ''
  },
  { deep: true },
)

const settings = ref<DnsSettings>({
  upstreams: [],
  upstream_mode: 'parallel',
  cache_size: 10000,
  cache_min_ttl_secs: 15,
  cache_max_ttl_secs: 86400,
  negative_ttl_secs: 30,
  proxy_ttl_secs: 60,
  allowed_clients: [],
  rate_limit_qps: 0,
  fail_open: false,
})
const allowedClientsText = ref('')
const upstreamRows = ref<UpstreamRow[]>([])
const useSystemDns = ref(true)
const settingsLoading = ref(true)
const settingsSaving = ref(false)
const settingsError = ref('')
const settingsLoaded = ref(false)

const qtypeNames: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  64: 'SVCB',
  65: 'HTTPS',
  255: 'ANY',
}

let policiesSeq = 0

async function loadPolicies() {
  const seq = ++policiesSeq
  try {
    const rows = await api<DnsPolicy[]>('/api/v1/dns/policies')
    if (seq === policiesSeq) policies.value = rows
  } catch (cause) {
    if (seq === policiesSeq) {
      toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
    }
  }
}

function parseUpstream(spec: string): UpstreamRow {
  if (spec.startsWith('https://')) return { key: randomKey(), kind: 'doh', value: spec }
  if (spec.startsWith('tls://')) return { key: randomKey(), kind: 'dot', value: spec.slice(6) }
  if (spec.startsWith('tcp://')) return { key: randomKey(), kind: 'tcp', value: spec.slice(6) }
  if (spec.startsWith('udp://')) return { key: randomKey(), kind: 'udp', value: spec.slice(6) }
  return { key: randomKey(), kind: 'udp', value: spec }
}

function upstreamSpec(row: UpstreamRow) {
  const value = row.value.trim()
  switch (row.kind) {
    case 'doh':
      return value.startsWith('https://') ? value : `https://${value}`
    case 'dot':
      return value.startsWith('tls://') ? value : `tls://${value}`
    case 'tcp':
      return value.startsWith('tcp://') ? value : `tcp://${value}`
    default:
      return value.startsWith('udp://') ? value : value
  }
}

async function loadSettings() {
  settingsLoading.value = true
  settingsError.value = ''
  settingsLoaded.value = false
  try {
    const value = await api<DnsSettings>('/api/v1/dns/settings')
    settings.value = {
      ...value,
      allowed_clients: value.allowed_clients ?? [],
      rate_limit_qps: value.rate_limit_qps ?? 0,
      fail_open: value.fail_open ?? false,
      negative_ttl_secs: value.negative_ttl_secs ?? 30,
    }
    allowedClientsText.value = (value.allowed_clients ?? []).join('\n')
    upstreamRows.value = value.upstreams.map(parseUpstream)
    useSystemDns.value = value.upstreams.length === 0
    settingsLoaded.value = true
  } catch (cause) {
    settingsError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    settingsLoading.value = false
  }
}

async function saveSettings() {
  if (settingsSaving.value || !settingsLoaded.value) return
  settingsSaving.value = true
  settingsError.value = ''
  try {
    const upstreams = useSystemDns.value
      ? []
      : upstreamRows.value.map(upstreamSpec).filter((value) => value.trim())
    settings.value = await api<DnsSettings>('/api/v1/dns/settings', {
      method: 'PUT',
      body: JSON.stringify({
        ...settings.value,
        upstreams,
        allowed_clients: allowedClientsText.value
          .split(/\r?\n/)
          .map((value) => value.trim())
          .filter(Boolean),
      }),
    })
    allowedClientsText.value = (settings.value.allowed_clients ?? []).join('\n')
    upstreamRows.value = settings.value.upstreams.map(parseUpstream)
    useSystemDns.value = settings.value.upstreams.length === 0
    toast.success(t('dns.settingsSaved'))
  } catch (cause) {
    settingsError.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    settingsSaving.value = false
  }
}

function addUpstream(kind: UpstreamKind = 'udp') {
  upstreamRows.value.push({ key: randomKey(), kind, value: '' })
  useSystemDns.value = false
}

function removeUpstream(index: number) {
  upstreamRows.value.splice(index, 1)
  if (!upstreamRows.value.length) useSystemDns.value = true
}

async function loadAll() {
  loading.value = true
  settingsLoading.value = true
  await Promise.all([loadPolicies(), loadSettings()])
  loading.value = false
}

function resetForm() {
  form.value = {
    name: '',
    enabled: true,
    audit: true,
    priority: 1000,
    action: 'proxy',
    domains: '',
    clientCidrs: '',
    qtypes: [],
    redirectIp: '',
  }
  extraMatch = {}
  extraParams = {}
  formError.value = ''
}

function openNew() {
  editing.value = null
  resetForm()
  dialogOpen.value = true
}

function openEdit(row: DnsPolicy) {
  editing.value = row
  resetForm()
  const match = row.match ?? {}
  const params = row.params ?? {}
  const domainValue = match.domains ?? match.domain
  const domains = Array.isArray(domainValue)
    ? domainValue.join('\n')
    : typeof domainValue === 'string'
      ? domainValue
      : ''
  const cidrs = Array.isArray(match.client_cidrs) ? match.client_cidrs.join('\n') : ''
  const qtypes = Array.isArray(match.qtypes)
    ? match.qtypes.map((value) => (typeof value === 'number' ? (qtypeNames[value] ?? String(value)) : String(value)))
    : []
  const knownMatch = new Set(['domains', 'domain', 'client_cidrs', 'qtypes'])
  const knownParams = new Set(['ip', 'ipv4', 'ipv6'])
  extraMatch = Object.fromEntries(Object.entries(match).filter(([key]) => !knownMatch.has(key)))
  extraParams = Object.fromEntries(Object.entries(params).filter(([key]) => !knownParams.has(key)))
  form.value = {
    name: row.name,
    enabled: row.enabled,
    audit: row.audit !== false,
    priority: row.priority,
    action: row.action,
    domains,
    clientCidrs: cidrs,
    qtypes,
    redirectIp: String(params.ip ?? params.ipv4 ?? params.ipv6 ?? ''),
  }
  dialogOpen.value = true
}

function toggleQtype(value: string) {
  const index = form.value.qtypes.indexOf(value)
  if (index >= 0) form.value.qtypes.splice(index, 1)
  else form.value.qtypes.push(value)
}

async function save() {
  if (saving.value) return
  formError.value = ''
  if (!form.value.name.trim()) {
    formError.value = t('dns.policyNameRequired')
    return
  }
  if (form.value.action === 'redirect' && !form.value.redirectIp.trim()) {
    formError.value = t('dns.redirectIpRequired')
    return
  }
  saving.value = true
  try {
    const domains = form.value.domains
      .split(/\r?\n/)
      .map((value) => value.trim())
      .filter(Boolean)
    const cidrs = form.value.clientCidrs
      .split(/\r?\n/)
      .map((value) => value.trim())
      .filter(Boolean)
    const match: Record<string, unknown> = { ...extraMatch }
    if (domains.length) match.domains = domains
    if (cidrs.length) match.client_cidrs = cidrs
    if (form.value.qtypes.length) match.qtypes = form.value.qtypes
    const params: Record<string, unknown> = { ...extraParams }
    if (form.value.action === 'redirect') params.ip = form.value.redirectIp.trim()
    const body = {
      name: form.value.name.trim(),
      enabled: form.value.enabled,
      audit: form.value.audit,
      priority: Number.isFinite(Number(form.value.priority)) ? Number(form.value.priority) : 1000,
      action: form.value.action,
      match,
      params,
    }
    if (editing.value) {
      await api(`/api/v1/dns/policies/${editing.value.id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      })
    } else {
      await api('/api/v1/dns/policies', { method: 'POST', body: JSON.stringify(body) })
    }
    dialogOpen.value = false
    toast.success(t('dns.policySaved'))
    await loadPolicies()
  } catch (cause) {
    formError.value =
      cause instanceof ApiError ? cause.message : cause instanceof Error ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

async function togglePolicy(row: DnsPolicy) {
  try {
    await api(`/api/v1/dns/policies/${row.id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: row.name,
        enabled: !row.enabled,
        audit: row.audit !== false,
        priority: row.priority,
        action: row.action,
        match: row.match,
        params: row.params,
      }),
    })
    await loadPolicies()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function removePolicy(row: DnsPolicy) {
  if (!window.confirm(t('dns.deleteConfirm'))) return
  try {
    await api(`/api/v1/dns/policies/${row.id}`, { method: 'DELETE' })
    await loadPolicies()
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

function policyDomains(row: DnsPolicy) {
  const match = row.match ?? {}
  const domains = match.domains ?? match.domain
  if (Array.isArray(domains)) return domains.join(', ')
  if (typeof domains === 'string') return domains
  return t('dns.allDomains')
}

function policyParams(row: DnsPolicy) {
  if (row.action === 'redirect' && row.params?.ip) return `→ ${row.params.ip}`
  return ''
}

function policyQtypes(row: DnsPolicy): string[] {
  const qtypes = row.match?.qtypes
  if (!Array.isArray(qtypes) || !qtypes.length) return []
  return qtypes.map((value) => qtypeNames[Number(value)] ?? String(value))
}

function policyClientCidrs(row: DnsPolicy): string[] {
  const cidrs = row.match?.client_cidrs
  if (!Array.isArray(cidrs) || !cidrs.length) return []
  return cidrs.map(String)
}

function policySummary(row: DnsPolicy) {
  const parts = [policyDomains(row)]
  const qtypes = policyQtypes(row)
  if (qtypes.length) parts.push(`${t('dns.qtypeBadge')}: ${qtypes.join('/')}`)
  const cidrs = policyClientCidrs(row)
  if (cidrs.length) parts.push(`${t('dns.clientBadge')}: ${cidrs.join(', ')}`)
  const params = policyParams(row)
  if (params) parts.push(params)
  return parts.filter(Boolean).join(' · ')
}

const filteredPolicies = computed(() => {
  const q = policyFilters.value.q.trim().toLowerCase()
  return policies.value.filter((row) => {
    if (policyFilters.value.action && row.action !== policyFilters.value.action) return false
    if (policyFilters.value.enabled === 'enabled' && !row.enabled) return false
    if (policyFilters.value.enabled === 'disabled' && row.enabled) return false
    if (!q) return true
    const haystack = [row.name, policyDomains(row), ...policyQtypes(row), ...policyClientCidrs(row)]
      .join(' ')
      .toLowerCase()
    return haystack.includes(q)
  })
})

const policyPageCount = computed(() => Math.max(1, Math.ceil(filteredPolicies.value.length / policyPageSize.value)))
const pagedPolicies = computed(() => {
  const start = (policyPage.value - 1) * policyPageSize.value
  return filteredPolicies.value.slice(start, start + policyPageSize.value)
})

watch(
  () => [policyFilters.value.q, policyFilters.value.action, policyFilters.value.enabled],
  () => {
    policyPage.value = 1
  },
)

watch(policyPageCount, (count) => {
  if (policyPage.value > count) policyPage.value = count
})

function clearPolicyFilters() {
  policyFilters.value = { q: '', action: '', enabled: '' }
  policyPage.value = 1
}

function changePolicyPageSize(value: number) {
  policyPageSize.value = value
  policyPage.value = 1
}

const upstreamSummary = computed(() => {
  if (settings.value.upstreams.length === 0) return t('dns.systemResolver')
  return settings.value.upstreams.join(', ')
})

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col gap-3">
    <section class="card shrink-0 px-3 py-2.5">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-1 rounded-xl bg-surface-2 p-1">
          <button type="button" class="tab-btn" :class="{ active: tab === 'policies' }" @click="tab = 'policies'">
            {{ t('dns.policies') }} ({{ policies.length }})
          </button>
          <button type="button" class="tab-btn" :class="{ active: tab === 'upstream' }" @click="tab = 'upstream'">
            {{ t('dns.upstream') }}
          </button>
        </div>
        <div class="ml-auto flex items-center gap-2">
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 p-0" :disabled="loading" :aria-label="t('common.refresh')" :title="t('common.refresh')" @click="loadAll">
            <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
          </button>
          <button v-if="tab === 'policies'" type="button" class="btn btn-primary btn-sm h-8" @click="openNew">
            <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('dns.newPolicy') }}
          </button>
        </div>
      </div>
    </section>


    <template v-if="tab === 'policies'">
      <section class="card shrink-0 px-3 py-2.5">
        <div class="flex flex-wrap items-center gap-2">
          <Filter class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
          <label class="relative w-[220px] min-w-[180px] max-w-full shrink-0">
            <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" :stroke-width="1.8" />
            <input v-model="policyFilters.q" class="input h-8 py-1 pl-8 text-[11.5px]" :placeholder="t('dns.filterPolicies')" :aria-label="t('dns.filterPolicies')" />
          </label>
          <select v-model="policyFilters.action" class="select h-8 w-[120px] py-0 text-[11.5px]" :aria-label="t('common.action')">
            <option value="">{{ t('dns.allActions') }}</option>
            <option v-for="action in dnsActions" :key="action" :value="action">{{ dnsActionLabel(action) }}</option>
          </select>
          <select v-model="policyFilters.enabled" class="select h-8 w-[112px] py-0 text-[11.5px]" :aria-label="t('common.status')">
            <option value="">{{ t('dns.allStatus') }}</option>
            <option value="enabled">{{ t('common.enabled') }}</option>
            <option value="disabled">{{ t('common.disabled') }}</option>
          </select>
          <button type="button" class="btn btn-ghost btn-sm h-8 w-8 shrink-0 p-0" :title="t('common.clear')" :aria-label="t('common.clear')" @click="clearPolicyFilters">
            <RotateCcw class="h-3.5 w-3.5" :stroke-width="1.8" />
          </button>
        </div>
      </section>

      <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
        <div class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid" style="grid-template-columns: minmax(0, 220px) 92px 56px minmax(0, 1fr) 112px">
          <span>{{ t('common.name') }}</span>
          <span>{{ t('common.action') }}</span>
          <span>{{ t('common.priority') }}</span>
          <span>{{ t('dns.conditions') }}</span>
          <span class="text-right">{{ t('common.actions') }}</span>
        </div>

        <div class="scroll-thin min-h-0 flex-1 overflow-y-auto">
          <ul class="divide-y divide-line xl:hidden">
            <li v-for="row in pagedPolicies" :key="row.id" class="flex h-[46px] items-center gap-2 px-3">
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-1.5">
                  <span class="min-w-0 truncate text-[11.5px] text-text" :title="row.name">{{ row.name }}</span>
                  <span class="pill shrink-0 text-[9px]" :style="dnsActionStyle(row.action)">{{ policyActionLabel(row) }}</span>
                  <span class="shrink-0 font-mono text-[9px] text-muted">P{{ row.priority }}</span>
                </div>
                <div class="mt-0.5 flex flex-wrap items-center gap-1">
                  <span class="truncate font-mono text-[9px] text-muted" :title="policySummary(row)">{{ policySummary(row) }}</span>
                </div>
              </div>
              <div class="flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  role="switch"
                  class="relative h-5 w-9 shrink-0 rounded-full transition"
                  :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
                  :aria-checked="row.enabled"
                  :title="row.enabled ? t('dns.disablePolicy') : t('dns.enablePolicy')"
                  :aria-label="row.enabled ? t('dns.disablePolicy') : t('dns.enablePolicy')"
                  @click="togglePolicy(row)"
                >
                  <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
                </button>
                <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEdit(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
                <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removePolicy(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              </div>
            </li>
          </ul>

          <div class="hidden xl:block">
            <div
              v-for="row in pagedPolicies"
              :key="row.id"
              class="grid h-[38px] items-center gap-2 border-b border-line/30 px-4"
              style="grid-template-columns: minmax(0, 220px) 92px 56px minmax(0, 1fr) 112px"
            >
              <div class="truncate text-[12px] text-text" :title="row.name">{{ row.name }}</div>
              <div><span class="pill max-w-full truncate" :style="dnsActionStyle(row.action)" :title="policyActionLabel(row)">{{ policyActionLabel(row) }}</span></div>
              <div class="font-mono text-[11px] text-muted">{{ row.priority }}</div>
              <div class="min-w-0 truncate font-mono text-[10px] text-muted" :title="policySummary(row)">{{ policySummary(row) }}</div>
              <div class="flex items-center justify-end gap-1">
                <button
                  type="button"
                  role="switch"
                  class="relative h-5 w-9 shrink-0 rounded-full transition"
                  :style="{ background: row.enabled ? 'var(--accent)' : 'var(--surface-3)' }"
                  :aria-checked="row.enabled"
                  :title="row.enabled ? t('dns.disablePolicy') : t('dns.enablePolicy')"
                  :aria-label="row.enabled ? t('dns.disablePolicy') : t('dns.enablePolicy')"
                  @click="togglePolicy(row)"
                >
                  <span class="absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all" :style="{ left: row.enabled ? '18px' : '2px' }"></span>
                </button>
                <button type="button" class="icon-btn h-7 w-7" :title="t('common.edit')" :aria-label="t('common.edit')" @click="openEdit(row)"><Pencil class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
                <button type="button" class="icon-btn h-7 w-7" :title="t('common.delete')" :aria-label="t('common.delete')" @click="removePolicy(row)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
              </div>
            </div>
          </div>

          <EmptyState v-if="!loading && !filteredPolicies.length" :title="policies.length ? t('common.noResults') : t('dns.emptyPolicies')" />
        </div>
        <div v-if="pagedPolicies.length" class="shrink-0 px-4 pb-3">
          <PaginationBar
            :page="policyPage"
            :count="pagedPolicies.length"
            :has-prev="policyPage > 1"
            :has-next="policyPage < policyPageCount"
            :page-size="policyPageSize"
            :loading="loading"
            @prev="policyPage -= 1"
            @next="policyPage += 1"
            @update:page-size="changePolicyPageSize"
          />
        </div>
      </section>
    </template>

    <template v-else>
      <section class="card min-h-0 flex-1 overflow-y-auto p-4 sm:p-5">
        <header class="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 class="text-[15px] font-semibold text-text">{{ t('dns.upstreamTitle') }}</h2>
            <p class="mt-1 text-[11px] text-muted">{{ t('dns.upstreamHint') }}</p>
          </div>
          <span class="pill max-w-full truncate bg-surface-2 text-muted" :title="upstreamSummary">{{ upstreamSummary }}</span>
        </header>

        <p v-if="settingsError" class="error-banner mt-3">{{ settingsError }}</p>

        <div class="mt-4 grid grid-cols-1 gap-3 sm:max-w-xl">
          <label class="block">
            <span class="field-label">{{ t('dns.upstreamMode') }}</span>
            <select v-model="settings.upstream_mode" class="select" :disabled="useSystemDns">
              <option value="parallel">{{ t('dns.modeParallel') }}</option>
              <option value="load_balance">{{ t('dns.modeLoadBalance') }}</option>
              <option value="sequential">{{ t('dns.modeSequential') }}</option>
            </select>
            <span class="mt-1 block text-[10px] text-muted">{{ t('dns.upstreamModeHint') }}</span>
          </label>
        </div>

        <div class="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <label class="block">
            <span class="field-label">{{ t('dns.negativeTtl') }}</span>
            <input v-model.number="settings.negative_ttl_secs" type="number" min="1" class="input" />
          </label>
          <label class="block">
            <span class="field-label">{{ t('dns.rateLimit') }}</span>
            <input v-model.number="settings.rate_limit_qps" type="number" min="0" class="input" />
            <span class="mt-1 block text-[10px] text-muted">{{ t('dns.rateLimitHint') }}</span>
          </label>
          <label class="mt-1 flex items-center gap-2 self-start text-[11px] text-text sm:mt-6">
            <input v-model="settings.fail_open" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
            {{ t('dns.failOpen') }}
          </label>
        </div>

        <label class="mt-4 block">
          <span class="field-label">{{ t('dns.allowedClients') }}</span>
          <textarea
            v-model="allowedClientsText"
            class="textarea min-h-[76px] font-mono"
            :placeholder="t('dns.allowedClientsHint')"
          ></textarea>
        </label>

        <label class="mt-4 inline-flex items-center gap-2 text-[11px] text-text">
          <input v-model="useSystemDns" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
          {{ t('dns.systemResolver') }}
        </label>

        <div v-if="!useSystemDns" class="mt-4 space-y-2">
          <div v-for="(row, index) in upstreamRows" :key="row.key" class="flex flex-col gap-2 sm:flex-row">
            <select v-model="row.kind" class="select sm:w-[150px]">
              <option value="udp">UDP</option>
              <option value="tcp">TCP</option>
              <option value="doh">DoH</option>
              <option value="dot">DoT</option>
            </select>
            <input
              v-model="row.value"
              class="input sm:flex-1 font-mono"
              :placeholder="row.kind === 'doh' ? 'https://dns.example.com/dns-query' : row.kind === 'dot' ? 'dns.example.com:853' : '1.1.1.1:53'"
            />
            <button type="button" class="icon-btn shrink-0" @click="removeUpstream(index)"><Trash2 class="h-3.5 w-3.5" :stroke-width="1.8" /></button>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" @click="addUpstream()">
            <Plus class="h-3.5 w-3.5" :stroke-width="2" /> {{ t('dns.addUpstream') }}
          </button>
          <p v-if="!upstreamRows.length" class="text-[10px] text-muted">{{ t('dns.noUpstream') }}</p>
        </div>

        <div class="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <label class="block">
            <span class="field-label">{{ t('dns.cacheSize') }}</span>
            <input v-model.number="settings.cache_size" type="number" min="0" class="input" />
          </label>
          <label class="block">
            <span class="field-label">{{ t('dns.minTtl') }}</span>
            <input v-model.number="settings.cache_min_ttl_secs" type="number" min="0" class="input" />
          </label>
          <label class="block">
            <span class="field-label">{{ t('dns.maxTtl') }}</span>
            <input v-model.number="settings.cache_max_ttl_secs" type="number" min="1" class="input" />
          </label>
          <label class="block">
            <span class="field-label">{{ t('dns.proxyTtl') }}</span>
            <input v-model.number="settings.proxy_ttl_secs" type="number" min="1" class="input" />
          </label>
        </div>

        <div class="mt-5 flex justify-end border-t border-line pt-4">
          <button type="button" class="btn btn-primary" :disabled="settingsSaving || settingsLoading || !settingsLoaded" @click="saveSettings">
            {{ settingsSaving ? t('dns.applying') : t('common.save') }}
          </button>
        </div>
        <p class="mt-3 text-[10px] text-muted">{{ t('dns.applyHint') }}</p>
      </section>
    </template>

    <AppDialog
      :open="dialogOpen"
      :title="editing ? t('dns.editPolicy') : t('dns.newPolicy')"
      :error="formError"
      wide
      @close="dialogOpen = false"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="dialogOpen = false">{{ t('common.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" :disabled="saving" @click="save">
          {{ saving ? t('common.saving') : t('common.save') }}
        </button>
      </template>
      <form class="space-y-4" @submit.prevent="save">
        <div class="rounded-2xl border border-line p-4">
          <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label class="block sm:col-span-2">
              <span class="field-label">{{ t('dns.policyName') }}</span>
              <input v-model="form.name" class="input" required />
            </label>
            <label class="block">
              <span class="field-label">{{ t('dns.policyAction') }}</span>
              <select v-model="form.action" class="select">
                <option v-for="action in dnsActions" :key="action" :value="action">{{ dnsActionLabel(action) }}</option>
              </select>
              <span class="mt-1 block text-[10px] leading-5 text-muted">{{ t(`dns.actionHint.${form.action}`) }}</span>
            </label>
            <label class="block">
              <span class="field-label">{{ t('common.priority') }}</span>
              <input v-model.number="form.priority" class="input" type="number" min="0" />
            </label>
            <label v-if="form.action === 'redirect'" class="block sm:col-span-2">
              <span class="field-label">{{ t('dns.redirectIp') }}</span>
              <input v-model="form.redirectIp" class="input font-mono" placeholder="192.0.2.10" required />
            </label>
          </div>
          <div class="mt-3 flex flex-wrap items-center gap-4">
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.enabled" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('common.enabled') }}
            </label>
            <label class="inline-flex items-center gap-2 text-[11px] text-text">
              <input v-model="form.audit" type="checkbox" class="h-4 w-4 accent-[var(--accent)]" />
              {{ t('common.audit') }}
            </label>
          </div>
          <p class="mt-1 text-[10px] leading-5 text-muted">{{ t('common.auditHint') }}</p>
        </div>

        <div class="rounded-2xl border p-4" style="border-color: color-mix(in srgb, var(--accent) 28%, var(--border))">
          <p class="text-[10px] font-semibold uppercase tracking-[0.16em] text-accent-strong">{{ t('dns.matchConditions') }}</p>
          <p class="mt-1 text-[10px] text-muted">{{ t('dns.domainHint') }}</p>
          <label class="mt-3 block">
            <span class="field-label">{{ t('dns.domainPatterns') }}</span>
            <textarea v-model="form.domains" class="textarea font-mono" rows="5" spellcheck="false" placeholder="example.com&#10;*.ads.example.com&#10;contains:tracker&#10;regex:^ads\\." />
          </label>
          <div class="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label class="block">
              <span class="field-label">{{ t('dns.clientCidrs') }}</span>
              <textarea v-model="form.clientCidrs" class="textarea font-mono" rows="3" placeholder="10.0.0.0/8" />
            </label>
            <div class="block">
              <span class="field-label">{{ t('dns.qtypes') }}</span>
              <div class="flex flex-wrap gap-1.5">
                <button
                  v-for="qtype in qtypeOptions"
                  :key="qtype"
                  type="button"
                  class="pill transition"
                  :style="form.qtypes.includes(qtype)
                    ? { background: 'var(--accent)', color: '#fff' }
                    : { background: 'var(--surface-2)', color: 'var(--muted)' }"
                  @click="toggleQtype(qtype)"
                >
                  {{ qtype }}
                </button>
              </div>
              <p class="mt-2 text-[10px] text-muted">{{ t('dns.qtypesHint') }}</p>
            </div>
          </div>
        </div>

      </form>
    </AppDialog>
  </div>
</template>
