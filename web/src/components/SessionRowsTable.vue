<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { ConnectionRow, StreamRow } from '../lib/api'
import { formatBytes, formatDateTimeMs, shortIdTail } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { protocolStyle, statusPillStyle } from '../lib/ui'

const props = defineProps<{
  mode: 'connections' | 'streams'
  rows: ConnectionRow[] | StreamRow[]
  loading?: boolean
  resetKey?: string | number
}>()

const connectionRows = computed(() => (props.mode === 'connections' ? (props.rows as ConnectionRow[]) : []))
const streamRows = computed(() => (props.mode === 'streams' ? (props.rows as StreamRow[]) : []))

const emit = defineEmits<{ select: [row: StreamRow] }>()
const { t } = useI18n()
const scroller = ref<HTMLElement | null>(null)

watch(
  () => props.resetKey,
  () => {
    if (scroller.value) scroller.value.scrollTop = 0
  },
  { flush: 'post' },
)

const closeReasonKeys = new Set([
  'not_tls', 'hello_too_large', 'malformed_hello', 'client_closed', 'read_error', 'hello_timeout',
  'relay_no_sni', 'no_sni', 'rule_reset', 'rule_blocked', 'rule_relay', 'connect_relay',
  'http_proxy_closed', 'socks_http_closed', 'relay_dns_failed', 'relay_connect_failed',
  'relay_connect_timeout', 'relay_replay_failed', 'tls_handshake_failed', 'tls_handshake_timeout',
  'mitm_closed', 'mitm_header_timeout', 'mitm_client_closed', 'mitm_client_reset',
  'mitm_response_timeout', 'mitm_body_error', 'mitm_protocol_error', 'mitm_error',
  'http_closed', 'http_error', 'relay_error', 'relay_escape_relay',
  'relay_escape_direct', 'relay_ech', 'relay_no_ca', 'relay_alpn', 'relay_no_alpn', 'relay_bypass',
  'idle_timeout', 'shutdown', 'closed',
])

function closeReasonLabel(reason?: string | null) {
  if (!reason) return '—'
  return closeReasonKeys.has(reason) ? t(`sessions.reason.${reason}`) : reason
}

function closeReasonStyle(reason?: string | null) {
  if (!reason) return { background: 'var(--surface-2)', color: 'var(--muted)' }
  if (reason.includes('failed') || reason.includes('error') || reason.includes('blocked')) {
    return { background: 'var(--danger-soft)', color: 'var(--danger)' }
  }
  if (reason.includes('relay') || reason.includes('escape')) {
    return { background: 'var(--warning-soft)', color: 'var(--warning)' }
  }
  if (
    reason.includes('closed') ||
    reason.includes('timeout') ||
    reason.includes('shutdown') ||
    reason === 'mitm_client_reset'
  ) {
    return { background: 'var(--sky-soft)', color: 'var(--sky)' }
  }
  return { background: 'var(--teal-soft)', color: 'var(--teal)' }
}

function connectionState(row: ConnectionRow) {
  if (!row.ended_at) {
    const label = t('status.active')
    return {
      label,
      title: label,
      style: { background: 'var(--teal-soft)', color: 'var(--teal)' },
    }
  }
  const label = closeReasonLabel(row.close_reason)
  return {
    label,
    title: row.error_detail ? `${label}: ${row.error_detail}` : label,
    style: closeReasonStyle(row.close_reason),
  }
}

function connectionBytes(row: ConnectionRow, value: number) {
  return row.ended_at ? formatBytes(value) : '—'
}

function streamStatusStyle(row: StreamRow) {
  if (row.error) return { background: 'var(--danger-soft)', color: 'var(--danger)' }
  return statusPillStyle(row.status)
}

function endpoint(ip?: string | null, port?: number | null) {
  if (!ip) return '—'
  return port ? `${ip}:${port}` : ip
}

function tlsLabel(row: ConnectionRow) {
  return [row.tls_version || t('sessions.transportTcp'), row.alpn].filter(Boolean).join(' / ')
}

function streamLabel(row: StreamRow) {
  return `${row.host || '—'}${row.path || ''}`
}
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
    <div
      v-if="mode === 'connections'"
      class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid"
      style="grid-template-columns: 150px minmax(0, 1.2fr) minmax(0, 0.9fr) minmax(0, 1fr) 140px 64px 64px minmax(0, 0.9fr)"
    >
      <span>{{ t('table.time') }}</span>
      <span>{{ t('sessions.sni') }}</span>
      <span>{{ t('sessions.client') }}</span>
      <span>{{ t('sessions.server') }}</span>
      <span>{{ t('sessions.transport') }}</span>
      <span class="text-right">{{ t('sessions.bytesUp') }}</span>
      <span class="text-right">{{ t('sessions.bytesDown') }}</span>
      <span>{{ t('sessions.closeReason') }}</span>
    </div>
    <div
      v-else
      class="hidden shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:grid"
      style="grid-template-columns: 150px 96px minmax(0, 0.9fr) minmax(0, 1fr) minmax(0, 1fr) 60px 64px 64px"
    >
      <span>{{ t('table.time') }}</span>
      <span>{{ t('sessions.protocol') }}</span>
      <span>{{ t('table.host') }}</span>
      <span>{{ t('sessions.client') }}</span>
      <span>{{ t('sessions.server') }}</span>
      <span>{{ t('table.status') }}</span>
      <span class="text-right">{{ t('sessions.bytesUp') }}</span>
      <span class="text-right">{{ t('sessions.bytesDown') }}</span>
    </div>
    <div
      class="grid shrink-0 items-center gap-2 border-b border-line/60 bg-surface px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted xl:hidden"
      style="grid-template-columns: 96px 78px minmax(0, 1fr) 64px"
    >
      <span>{{ t('table.time') }}</span>
      <span>{{ mode === 'connections' ? t('sessions.transportShort') : t('sessions.protocol') }}</span>
      <span>{{ mode === 'connections' ? t('sessions.sni') : t('table.host') }}</span>
      <span class="text-right">{{ t('sessions.bytesDown') }}</span>
    </div>

    <div ref="scroller" class="scroll-thin relative min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
      <template v-if="mode === 'connections'">
        <div
          v-for="row in connectionRows"
          :key="row.id"
          class="hidden h-[38px] items-center gap-2 border-b border-line/30 px-3 xl:grid"
          style="grid-template-columns: 150px minmax(0, 1.2fr) minmax(0, 0.9fr) minmax(0, 1fr) 140px 64px 64px minmax(0, 0.9fr)"
        >
          <span class="whitespace-nowrap font-mono text-[10px] leading-none text-muted" :title="formatDateTimeMs(row.started_at)">{{ formatDateTimeMs(row.started_at) }}</span>
          <span class="flex min-w-0 flex-col justify-center">
            <span class="block truncate font-mono text-[11px] leading-[13px] text-text" :title="row.sni || '—'">{{ row.sni || '—' }}</span>
            <span class="block truncate font-mono text-[9px] leading-[11px] text-muted" :title="row.id">{{ shortIdTail(row.id) }}</span>
          </span>
          <span class="truncate font-mono text-[10px] text-muted" :title="endpoint(row.client_ip, row.client_port)">{{ endpoint(row.client_ip, row.client_port) }}</span>
          <span class="truncate font-mono text-[10px] text-muted" :title="endpoint(row.server_ip, row.server_port)">{{ endpoint(row.server_ip, row.server_port) }}</span>
          <span class="flex min-w-0 items-center gap-1" :title="tlsLabel(row)">
            <span class="pill shrink-0" :style="protocolStyle(row.tls_version || t('sessions.transportTcp'))">{{ row.tls_version || t('sessions.transportTcp') }}</span>
            <span class="truncate font-mono text-[9px] text-muted">{{ row.alpn || '' }}</span>
          </span>
          <span class="text-right font-mono text-[10px] text-muted" :title="String(row.bytes_up)">{{ connectionBytes(row, row.bytes_up) }}</span>
          <span class="text-right font-mono text-[10px] text-muted" :title="String(row.bytes_down)">{{ connectionBytes(row, row.bytes_down) }}</span>
          <span class="pill max-w-full truncate font-mono text-[9.5px]" :style="connectionState(row).style" :title="connectionState(row).title">{{ connectionState(row).label }}</span>
        </div>
        <div
          v-for="row in connectionRows"
          :key="`m-${row.id}`"
          class="grid h-[46px] items-center gap-2 border-b border-line/30 px-3 xl:hidden"
          style="grid-template-columns: 96px 78px minmax(0, 1fr) 64px"
        >
          <span class="font-mono text-[9.5px] leading-tight text-muted" :title="formatDateTimeMs(row.started_at)">
            <span class="block">{{ formatDateTimeMs(row.started_at).slice(0, 10) }}</span>
            <span class="block">{{ formatDateTimeMs(row.started_at).slice(11, 19) }}</span>
          </span>
          <span><span class="pill text-[9px]" :style="protocolStyle(row.tls_version || t('sessions.transportTcp'))" :title="tlsLabel(row)">{{ row.tls_version || t('sessions.transportTcp') }}</span></span>
          <span class="min-w-0">
            <span class="block truncate font-mono text-[10.5px] text-text" :title="row.sni || row.server_ip || '—'">{{ row.sni || row.server_ip || '—' }}</span>
            <span class="mt-0.5 flex items-center gap-1.5">
              <span class="truncate font-mono text-[9px] text-muted" :title="endpoint(row.client_ip, row.client_port)">{{ row.client_ip }}</span>
              <span class="pill max-w-full truncate font-mono text-[9px]" :style="connectionState(row).style" :title="connectionState(row).title">{{ connectionState(row).label }}</span>
            </span>
          </span>
          <span class="text-right font-mono text-[9.5px] text-muted" :title="String(row.bytes_down)">{{ connectionBytes(row, row.bytes_down) }}</span>
        </div>
      </template>

      <template v-else>
        <button
          v-for="row in streamRows"
          :key="row.id"
          type="button"
          class="hidden h-[38px] w-full items-center gap-2 border-b border-line/30 px-3 text-left xl:grid"
          style="grid-template-columns: 150px 96px minmax(0, 0.9fr) minmax(0, 1fr) minmax(0, 1fr) 60px 64px 64px"
          :title="streamLabel(row)"
          @click="emit('select', row)"
        >
          <span class="whitespace-nowrap font-mono text-[10px] leading-none text-muted" :title="formatDateTimeMs(row.started_at)">{{ formatDateTimeMs(row.started_at) }}</span>
          <span><span class="pill" :style="protocolStyle(row.protocol)">{{ row.protocol }}</span></span>
          <span class="flex min-w-0 flex-col justify-center">
            <span class="block truncate font-mono text-[11px] leading-[13px] text-text" :title="row.host || '—'">{{ row.host || '—' }}</span>
            <span class="block truncate font-mono text-[9px] leading-[11px] text-muted" :title="row.path || '—'">{{ row.path || '—' }}</span>
          </span>
          <span class="truncate font-mono text-[10px] text-muted" :title="endpoint(row.client_ip, row.client_port)">{{ endpoint(row.client_ip, row.client_port) }}</span>
          <span class="truncate font-mono text-[10px] text-muted" :title="endpoint(row.server_ip, row.server_port)">{{ endpoint(row.server_ip, row.server_port) }}</span>
          <span><span class="pill font-mono text-[10px]" :style="streamStatusStyle(row)" :title="row.status || '—'">{{ row.status || '—' }}</span></span>
          <span class="text-right font-mono text-[10px] text-muted" :title="String(row.bytes_up)">{{ formatBytes(row.bytes_up) }}</span>
          <span class="text-right font-mono text-[10px] text-muted" :title="String(row.bytes_down)">{{ formatBytes(row.bytes_down) }}</span>
        </button>
        <button
          v-for="row in streamRows"
          :key="`m-${row.id}`"
          type="button"
          class="grid h-[46px] w-full items-center gap-2 border-b border-line/30 px-3 text-left xl:hidden"
          style="grid-template-columns: 96px 78px minmax(0, 1fr) 64px"
          :title="streamLabel(row)"
          @click="emit('select', row)"
        >
          <span class="font-mono text-[9.5px] leading-tight text-muted" :title="formatDateTimeMs(row.started_at)">
            <span class="block">{{ formatDateTimeMs(row.started_at).slice(0, 10) }}</span>
            <span class="block">{{ formatDateTimeMs(row.started_at).slice(11, 19) }}</span>
          </span>
          <span><span class="pill text-[9px]" :style="protocolStyle(row.protocol)">{{ row.protocol }}</span></span>
          <span class="min-w-0">
            <span class="block truncate font-mono text-[10.5px] text-text" :title="row.host || '—'">{{ row.host || '—' }}</span>
            <span class="mt-0.5 flex items-center gap-1.5">
              <span class="pill shrink-0 text-[9px]" :style="streamStatusStyle(row)" :title="row.status || row.mode">{{ row.status || row.mode }}</span>
              <span class="truncate font-mono text-[9px] text-muted" :title="row.path || '—'">{{ row.path || '—' }}</span>
            </span>
          </span>
          <span class="text-right font-mono text-[9.5px] text-muted" :title="String(row.bytes_down)">{{ formatBytes(row.bytes_down) }}</span>
        </button>
      </template>

      <div v-if="!rows.length && !loading" class="flex h-full items-center justify-center p-6">
        <slot name="empty" />
      </div>
      <div v-if="loading && !rows.length" class="absolute inset-0 flex items-center justify-center bg-surface/60">
        <div class="flex items-center gap-2 rounded-xl border border-line bg-surface px-4 py-2 text-[11px] text-muted">
          <span class="h-3.5 w-3.5 animate-spin rounded-full border-2 border-accent/30 border-t-accent"></span>
          {{ t('common.loading') }}
        </div>
      </div>
    </div>
  </div>
</template>
