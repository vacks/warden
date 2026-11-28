<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Copy, Download, RefreshCw } from '@lucide/vue'

import AppDrawer from './AppDrawer.vue'
import HeadersTable from './HeadersTable.vue'
import TimingWaterfall from './TimingWaterfall.vue'
import { ApiError, api, downloadFile, type BodySummary, type LiveState, type TransactionRow } from '../lib/api'
import { useRuleNames } from '../lib/rule-names'
import { formatBytes, formatDateTimeMs, formatDuration, formatTime, shortId } from '../lib/format'
import { copyText } from '../lib/clipboard'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'
import { actionStyle, methodStyle, statusColor } from '../lib/ui'

type DetailRow = TransactionRow & { state?: LiveState }

interface TransactionDetail extends DetailRow {
  req_headers?: Record<string, string[]> | null
  resp_headers?: Record<string, string[]> | null
  trailers?: unknown
  tls?: Record<string, unknown> | null
  timings?: Record<string, unknown> | null
  bodies?: BodySummary[]
  body_expired?: { request?: boolean; response?: boolean }
}

const props = defineProps<{
  open: boolean
  row: DetailRow | null
}>()

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()
const ruleNames = useRuleNames()

const detail = ref<TransactionDetail | null>(null)
const loading = ref(false)
const error = ref('')
const tab = ref<'overview' | 'request' | 'response' | 'timeline'>('overview')
const bodyFormat = ref<Record<number, boolean>>({ 1: false, 2: false })
const now = ref(Date.now())
let loadSeq = 0
let timer: number | undefined

const current = computed(() => detail.value || props.row)
const matchedRuleLabels = computed(() => {
  const ids = current.value?.rule_ids ?? []
  const known = ids.map((id) => ruleNames.value[id]).filter((name): name is string => Boolean(name))
  const missing = ids.length - known.length
  return missing > 0 ? [...known, t('live.ruleDeleted')] : known
})
const pending = computed(() => {
  const state = props.row?.state
  return state !== undefined && state !== 'done' && state !== 'error'
})
const failed = computed(() => current.value?.state === 'error' || Boolean(current.value?.error))
const tabs = computed(() => [
  { key: 'overview' as const, label: t('live.overview') },
  { key: 'request' as const, label: t('live.request') },
  { key: 'response' as const, label: t('live.response') },
  { key: 'timeline' as const, label: t('live.timeline') },
])

function origin(row: TransactionRow) {
  const defaultPort = row.scheme === 'https' ? 443 : 80
  const authority = row.port && row.port !== defaultPort ? `${row.host}:${row.port}` : row.host
  return `${row.scheme}://${authority}`
}

function endpoint(row: TransactionRow) {
  return `${origin(row)}${row.path}${row.query ? `?${row.query}` : ''}`
}

const subtitle = computed(() => {
  const row = current.value
  if (!row) return ''
  return `${row.method} ${endpoint(row)}`
})

function sleep(ms: number) {
  return new Promise((resolve) => window.setTimeout(resolve, ms))
}

async function load() {
  if (!props.open || !props.row) return
  const sequence = ++loadSeq
  error.value = ''
  detail.value = null
  if (pending.value) {
    loading.value = false
    return
  }
  loading.value = true
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const value = await api<TransactionDetail>(
        `/api/v1/transactions/${props.row.id}?ts=${encodeURIComponent(props.row.ts)}`,
      )
      if (sequence !== loadSeq || !props.open) return
      detail.value = value
      loading.value = false
      return
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 404 && attempt < 5) {
        await sleep(350)
        continue
      }
      if (sequence === loadSeq) {
        error.value = cause instanceof Error ? cause.message : t('live.detailError')
        loading.value = false
      }
      return
    }
  }
  if (sequence === loadSeq) {
    error.value = t('live.detailPending')
    loading.value = false
  }
}

watch(
  () => (props.open ? props.row?.id ?? '' : ''),
  () => {
    if (!props.open) return
    tab.value = 'overview'
    bodyFormat.value = { 1: false, 2: false }
    void load()
  },
  { immediate: true },
)

watch(
  () => props.row?.state,
  () => {
    if (props.open) void load()
  },
)

watch(
  () => props.open,
  (open) => {
    window.clearInterval(timer)
    if (open) {
      now.value = Date.now()
      timer = window.setInterval(() => {
        now.value = Date.now()
      }, 500)
    }
  },
)

onBeforeUnmount(() => window.clearInterval(timer))

function pretty(value: unknown): string {
  if (value === null || value === undefined) return '—'
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

function bodyFor(direction: number): BodySummary | undefined {
  return detail.value?.bodies?.find((body) => body.direction === direction)
}

function bodyExpired(direction: number) {
  return direction === 1
    ? detail.value?.body_expired?.request === true
    : detail.value?.body_expired?.response === true
}

function bodyMime(body: BodySummary) {
  return (body.detected_mime || body.content_type || '')
    .split(';')[0]
    .trim()
    .toLowerCase()
}

function formatMarkup(value: string) {
  const lines = value.replace(/>\s*</g, '><').replace(/></g, '>\n<').split('\n')
  let depth = 0
  const output: string[] = []
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed) continue
    if (/^<\//.test(trimmed)) depth = Math.max(0, depth - 1)
    output.push(`${'  '.repeat(depth)}${trimmed}`)
    if (/^<[^!/][^>]*[^/]>$/.test(trimmed) && !/^<[^>]+>.*<\/[^>]+>$/.test(trimmed)) {
      depth += 1
    }
  }
  return output.join('\n')
}

function formattedPreview(body: BodySummary): string | null {
  const preview = body.preview
  if (!preview) return null
  const mime = bodyMime(body)
  const trimmed = preview.trimStart()
  if (mime.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.stringify(JSON.parse(preview), null, 2)
    } catch {
      // Truncated or malformed JSON stays in its original form.
    }
  }
  if (
    mime.includes('xml') ||
    mime.includes('html') ||
    (trimmed.startsWith('<') && preview.includes('>'))
  ) {
    return formatMarkup(preview)
  }
  return null
}

const bodyViews = computed(() => {
  const views: Record<number, { canFormat: boolean; text: string }> = {}
  for (const direction of [1, 2]) {
    const body = bodyFor(direction)
    if (!body?.preview) continue
    const formatted = formattedPreview(body)
    views[direction] = {
      canFormat: Boolean(formatted),
      text: bodyFormat.value[direction] && formatted ? formatted : body.preview,
    }
  }
  return views
})

function toggleBodyFormat(direction: number) {
  bodyFormat.value[direction] = !bodyFormat.value[direction]
}

function skipReasonLabel(reason?: string | null) {
  if (reason === 'quota') return t('live.reason.quota')
  if (reason === 'decode_failed') return t('live.reason.decodeFailed')
  if (reason === 'binary_size') return t('live.reason.binarySize')
  if (reason === 'binary_prefix') return t('live.reason.binaryPrefix')
  return reason || ''
}

function bodyExtension(body: BodySummary) {
  const mime = (body.detected_mime || body.content_type || '')
    .split(';')[0]
    .trim()
    .toLowerCase()
  const extensions: Record<string, string> = {
    'text/plain': 'txt',
    'text/html': 'html',
    'text/css': 'css',
    'text/xml': 'xml',
    'application/xml': 'xml',
    'application/json': 'json',
    'application/javascript': 'js',
    'application/pdf': 'pdf',
    'application/zip': 'zip',
    'application/gzip': 'gz',
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/gif': 'gif',
    'image/webp': 'webp',
    'image/svg+xml': 'svg',
    'video/mp4': 'mp4',
    'audio/mpeg': 'mp3',
  }
  return extensions[mime] || 'bin'
}

async function downloadBody(body: BodySummary) {
  if (!body.content_url) return
  const filename = `warden-body-${shortId(body.id || 'inline')}.${bodyExtension(body)}`
  if (body.content_url.startsWith('data:')) {
    const anchor = document.createElement('a')
    anchor.href = body.content_url
    anchor.download = filename
    anchor.click()
    return
  }
  try {
    await downloadFile(
      `${body.content_url}${body.content_url.includes('?') ? '&' : '?'}download=true`,
      filename,
    )
  } catch (cause) {
    toast.error(cause instanceof ApiError ? cause.message : t('common.error'))
  }
}

async function copyUrl() {
  const row = current.value
  if (!row) return
  try {
    if (!(await copyText(endpoint(row)))) throw new Error('copy failed')
    toast.success(t('live.copied'))
  } catch {
    toast.error(t('common.error'))
  }
}

function actionLabel(action?: string | null) {
  if (!action) return t('live.pending')
  const known = ['allow', 'block', 'reset', 'redirect', 'rewrite', 'relay', 'mock']
  return known.includes(action) ? t(`action.${action}`) : action
}
</script>

<template>
  <AppDrawer :open="open" :title="t('live.detail')" :subtitle="subtitle" :error="error" @close="emit('close')">
    <template #actions>
      <button v-if="current" type="button" class="btn btn-ghost btn-sm" @click="copyUrl">
        <Copy class="h-3.5 w-3.5" :stroke-width="1.8" />
        {{ t('live.copy') }}
      </button>
      <button v-if="!pending && row" type="button" class="btn btn-ghost btn-sm" :disabled="loading" @click="load">
        <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" :stroke-width="1.8" />
      </button>
      <button type="button" class="btn btn-ghost btn-sm" @click="emit('close')">{{ t('common.close') }}</button>
    </template>

    <div v-if="loading" class="py-12 text-center text-[11px] text-muted">{{ t('common.loading') }}</div>

    <div v-else-if="current" class="space-y-4">
      <div class="flex flex-wrap items-center gap-2">
        <span class="pill" :style="methodStyle(current.method)">{{ current.method }}</span>
        <span
          v-if="pending"
          class="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[10px] font-medium"
          :style="{ background: 'var(--accent-soft)', color: 'var(--accent-strong)' }"
        >
          <span class="live-dot"></span>{{ t('live.pending') }}
        </span>
        <span
          v-else
          class="pill font-mono"
          :style="{ color: statusColor(current.status), background: 'var(--surface-2)' }"
        >{{ current.status ?? '—' }}</span>
        <span class="pill" :style="actionStyle(current.action)">{{ actionLabel(current.action) }}</span>
        <span v-if="current.http_version" class="pill bg-surface-2 text-muted">{{ current.http_version }}</span>
        <span class="ml-auto font-mono text-[10px] text-muted">{{ formatTime(current.ts, true) }}</span>
      </div>

      <div class="flex gap-1 overflow-x-auto border-b border-line pb-2">
        <button
          v-for="item in tabs"
          :key="item.key"
          type="button"
          class="shrink-0 rounded-lg px-3 py-1.5 text-[11.5px] transition"
          :class="tab === item.key ? 'bg-accent-soft font-semibold text-accent-strong' : 'text-muted hover:text-text'"
          @click="tab = item.key"
        >
          {{ item.label }}
        </button>
      </div>

      <div v-if="tab === 'overview'" class="space-y-4">
        <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.host') }}</p>
            <p class="mt-1 break-all font-mono text-[11.5px] text-text">{{ origin(current) }}</p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.client') }}</p>
            <p class="mt-1 font-mono text-[11.5px] text-text">{{ current.client_ip }}</p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.size') }} / {{ t('live.bytes') }}</p>
            <p class="mt-1 font-mono text-[11.5px] text-text">
              {{ formatBytes(current.req_bytes + current.resp_bytes) }}
              <span class="text-muted">({{ formatBytes(current.req_bytes) }} ↑ / {{ formatBytes(current.resp_bytes) }} ↓)</span>
            </p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.duration') }}</p>
            <p class="mt-1 font-mono text-[11.5px] text-text">
              {{ pending ? formatDuration((now - Date.parse(current.ts)) * 1000) : formatDuration(current.duration_us) }}
            </p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.ttfb') }}</p>
            <p class="mt-1 font-mono text-[11.5px] text-text">{{ formatDuration(current.ttfb_us) }}</p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.startedAt') }}</p>
            <p class="mt-1 font-mono text-[11.5px] text-text">{{ formatDateTimeMs(current.ts) }}</p>
          </div>
          <div class="rounded-xl border border-line bg-surface-2/35 px-3.5 py-2.5 lg:col-span-2">
            <p class="text-[10px] uppercase tracking-[0.08em] text-muted">{{ t('live.path') }}</p>
            <p class="mt-1 break-all font-mono text-[11.5px] text-text">{{ current.path }}{{ current.query ? `?${current.query}` : '' }}</p>
          </div>
        </div>

        <p v-if="current.error" class="error-banner">{{ current.error }}</p>

        <section v-if="current.rule_ids?.length">
          <h3 class="mb-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">{{ t('live.rulesMatched') }}</h3>
          <div class="flex flex-wrap gap-1.5">
            <span v-for="name in matchedRuleLabels" :key="name" class="pill bg-accent-soft font-accent-strong">{{ name }}</span>
          </div>
        </section>

        <div v-if="detail?.tls" class="rounded-xl border border-line p-3">
          <h3 class="mb-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">TLS</h3>
          <pre class="code-block">{{ pretty(detail.tls) }}</pre>
        </div>
      </div>

      <div v-else-if="tab === 'request'" class="space-y-4">
        <p v-if="pending" class="rounded-xl border border-accent/25 bg-accent-soft/40 p-4 text-[11.5px] text-muted">{{ t('live.pendingHint') }}</p>
        <template v-else>
          <HeadersTable :headers="detail?.req_headers" :title="t('live.requestHeaders')" />
          <section class="rounded-xl border border-line p-3">
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="text-[12px] font-semibold text-text">{{ t('traffic.requestBody') }}</h3>
              <template v-if="bodyFor(1)">
                <span class="pill bg-surface-2 text-muted">{{ formatBytes(bodyFor(1)!.wire_size) }}</span>
                <span v-if="bodyFor(1)!.content_type" class="pill bg-surface-2 text-muted">{{ bodyFor(1)!.content_type }}</span>
                <span v-if="bodyFor(1)!.truncated" class="pill" style="background: var(--warning-soft); color: var(--warning)">{{ t('live.truncated') }}</span>
                <span v-if="bodyFor(1)!.skip_reason === 'binary_prefix'" class="pill bg-surface-2 text-muted">{{ t('live.reason.binaryPrefix') }}</span>
                <button v-if="bodyViews[1]?.canFormat" type="button" class="btn btn-ghost btn-sm ml-auto" @click="toggleBodyFormat(1)">
                  {{ bodyFormat[1] ? t('live.raw') : t('live.format') }}
                </button>
                <button v-if="bodyFor(1)!.downloadable !== false && !bodyFor(1)!.content_expired" type="button" class="btn btn-ghost btn-sm" :class="{ 'ml-auto': !bodyViews[1]?.canFormat }" @click="downloadBody(bodyFor(1)!)">
                  <Download class="h-3.5 w-3.5" :stroke-width="1.8" />{{ bodyFor(1)!.skip_reason === 'binary_prefix' ? t('live.downloadPrefix') : t('live.download') }}
                </button>
              </template>
            </div>
            <template v-if="bodyFor(1)">
              <template v-if="bodyFor(1)!.content_expired">
                <p class="error-banner mt-2">{{ t('live.bodyExpired') }}</p>
              </template>
              <p v-else-if="bodyFor(1)!.omitted" class="mt-2 text-[11px] text-muted">{{ skipReasonLabel(bodyFor(1)!.skip_reason) || t('live.omitted') }}</p>
              <template v-else>
                <pre v-if="bodyFor(1)!.preview" class="code-block mt-2">{{ bodyViews[1]?.text }}</pre>
                <p v-else class="mt-2 text-[11px] text-muted">{{ t('live.preview') }} — {{ bodyFor(1)!.detected_mime || t('live.binary') }}</p>
                <p v-if="bodyFor(1)!.skip_reason === 'binary_prefix'" class="mt-2 text-[11px] text-muted">{{ t('live.binaryPrefixNote') }}</p>
              </template>
            </template>
            <p v-else-if="bodyExpired(1)" class="error-banner mt-2">{{ t('live.bodyExpired') }}</p>
            <p v-else class="mt-2 text-[11px] text-muted">{{ t('live.noBody') }}</p>
          </section>
        </template>
      </div>

      <div v-else-if="tab === 'response'" class="space-y-4">
        <p v-if="pending" class="rounded-xl border border-accent/25 bg-accent-soft/40 p-4 text-[11.5px] text-muted">{{ t('live.pendingHint') }}</p>
        <template v-else>
          <HeadersTable :headers="detail?.resp_headers" :title="t('live.responseHeaders')" />
          <section class="rounded-xl border border-line p-3">
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="text-[12px] font-semibold text-text">{{ t('traffic.responseBody') }}</h3>
              <template v-if="bodyFor(2)">
                <span class="pill bg-surface-2 text-muted">{{ formatBytes(bodyFor(2)!.wire_size) }}</span>
                <span v-if="bodyFor(2)!.content_type" class="pill bg-surface-2 text-muted">{{ bodyFor(2)!.content_type }}</span>
                <span v-if="bodyFor(2)!.truncated" class="pill" style="background: var(--warning-soft); color: var(--warning)">{{ t('live.truncated') }}</span>
                <span v-if="bodyFor(2)!.skip_reason === 'binary_prefix'" class="pill bg-surface-2 text-muted">{{ t('live.reason.binaryPrefix') }}</span>
                <button v-if="bodyViews[2]?.canFormat" type="button" class="btn btn-ghost btn-sm ml-auto" @click="toggleBodyFormat(2)">
                  {{ bodyFormat[2] ? t('live.raw') : t('live.format') }}
                </button>
                <button v-if="bodyFor(2)!.downloadable !== false && !bodyFor(2)!.content_expired" type="button" class="btn btn-ghost btn-sm" :class="{ 'ml-auto': !bodyViews[2]?.canFormat }" @click="downloadBody(bodyFor(2)!)">
                  <Download class="h-3.5 w-3.5" :stroke-width="1.8" />{{ bodyFor(2)!.skip_reason === 'binary_prefix' ? t('live.downloadPrefix') : t('live.download') }}
                </button>
              </template>
            </div>
            <template v-if="bodyFor(2)">
              <template v-if="bodyFor(2)!.content_expired">
                <p class="error-banner mt-2">{{ t('live.bodyExpired') }}</p>
              </template>
              <p v-else-if="bodyFor(2)!.omitted" class="mt-2 text-[11px] text-muted">{{ skipReasonLabel(bodyFor(2)!.skip_reason) || t('live.omitted') }}</p>
              <template v-else>
                <pre v-if="bodyFor(2)!.preview" class="code-block mt-2">{{ bodyViews[2]?.text }}</pre>
                <p v-else class="mt-2 text-[11px] text-muted">{{ t('live.preview') }} — {{ bodyFor(2)!.detected_mime || t('live.binary') }}</p>
                <p v-if="bodyFor(2)!.skip_reason === 'binary_prefix'" class="mt-2 text-[11px] text-muted">{{ t('live.binaryPrefixNote') }}</p>
              </template>
            </template>
            <p v-else-if="bodyExpired(2)" class="error-banner mt-2">{{ t('live.bodyExpired') }}</p>
            <p v-else class="mt-2 text-[11px] text-muted">{{ t('live.noBody') }}</p>
          </section>
        </template>
      </div>

      <div v-else>
        <TimingWaterfall
          :timings="detail?.timings"
          :ttfb-us="current.ttfb_us"
          :duration-us="current.duration_us"
          :started-at="current.ts"
          :pending="pending"
          :failed="failed"
          :now="now"
        />
      </div>
    </div>
  </AppDrawer>
</template>

<style scoped>
.live-dot {
  display: inline-block;
  height: 6px;
  width: 6px;
  border-radius: 999px;
  background: currentColor;
  animation: live-breathe 1.5s ease-in-out infinite;
}
@keyframes live-breathe {
  0%,
  100% {
    opacity: 0.4;
  }
  50% {
    opacity: 1;
  }
}
@media (prefers-reduced-motion: reduce) {
  .live-dot {
    animation: none;
    opacity: 1;
  }
}
</style>
