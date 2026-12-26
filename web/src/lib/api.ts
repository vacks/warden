import { computed, ref } from 'vue'

import { localizeServerError } from './server-errors'

export interface SessionUser {
  id: string
  username: string
  role: string
  session_expires_at?: string
  cookie_secure?: boolean
}

export interface DashboardResponse {
  stats: {
    requests_24h: number
    connections_24h: number
    errors_24h: number
    blocked_24h: number
    bytes_in_24h: number
    bytes_out_24h: number
    dns_24h: number
    active_rules: number
    dns_policies: number
  }
  series: SeriesPoint[]
  top_hosts: TopHost[]
  protocols: ProtocolPoint[]
  dns_recent: DnsQuery[]
  ca: CaSummary[]
  escape: string
  mode: string
  version: string
  uptime_secs: number
}

export interface SeriesPoint {
  bucket: string
  requests: number
  bytes_in: number
  bytes_out: number
  errors: number
}

export interface TopHost {
  host: string
  requests: number
  bytes: number
}

export interface ProtocolPoint {
  protocol: string | null
  requests: number
}

export interface TransactionRow {
  ts: string
  id: string
  connection_id?: string | null
  client_ip: string
  scheme: string
  host: string
  port: number
  method: string
  path: string
  query?: string | null
  http_version?: string | null
  status?: number | null
  req_bytes: number
  resp_bytes: number
  duration_us?: number | null
  ttfb_us?: number | null
  rule_ids?: string[] | null
  action?: string | null
  error?: string | null
  flags: number
  req_headers?: Record<string, string[]> | null
  resp_headers?: Record<string, string[]> | null
  trailers?: unknown
  tls?: Record<string, unknown> | null
  timings?: Record<string, unknown> | null
  bodies?: BodySummary[]
}

export type LiveState = 'received' | 'upstream' | 'responding' | 'done' | 'error'

export interface LiveTransactionRow extends TransactionRow {
  state: LiveState
}

export interface BodySummary {
  id?: string
  ts?: string
  transaction_id?: string
  direction: number
  kind: 'request' | 'response'
  wire_size: number
  decoded_size?: number | null
  content_type?: string | null
  detected_mime?: string | null
  charset?: string | null
  content_encoding?: string | null
  is_text: boolean
  sha256?: string
  preview?: string | null
  truncated: boolean
  omitted: boolean
  skip_reason?: string | null
  content_expired?: boolean
  expires_at?: string
  content_url?: string
  downloadable?: boolean
}

export interface ConnectionRow {
  ts: string
  id: string
  client_ip: string
  client_port: number
  server_ip?: string | null
  server_port?: number | null
  sni?: string | null
  tls_version?: string | null
  alpn?: string | null
  started_at: string
  ended_at?: string | null
  bytes_up: number
  bytes_down: number
  close_reason?: string | null
  error_detail?: string | null
}

export interface StreamRow {
  ts: string
  id: string
  connection_id?: string | null
  transaction_id?: string | null
  client_ip?: string | null
  client_port?: number | null
  server_ip?: string | null
  server_port?: number | null
  protocol: string
  host?: string | null
  path?: string | null
  mode: string
  status?: string | null
  error?: string | null
  grpc_status?: string | null
  trailers?: unknown
  rule_ids?: string[] | null
  started_at: string
  ended_at?: string | null
  messages_up: number
  messages_down: number
  bytes_up: number
  bytes_down: number
  close_code?: string | null
  truncated: boolean
}

export type DnsUpstreamMode = 'parallel' | 'load_balance' | 'sequential'

export interface DnsSettings {
  upstreams: string[]
  upstream_mode: DnsUpstreamMode
  cache_size: number
  cache_min_ttl_secs: number
  cache_max_ttl_secs: number
  negative_ttl_secs: number
  proxy_ttl_secs: number
  allowed_clients: string[]
  rate_limit_qps: number
  fail_open: boolean
}

export interface DnsQuery {
  ts: string
  id: string
  client_ip: string
  qname: string
  qtype: number
  action: string
  answers?: unknown
  upstream?: string | null
  latency_us?: number | null
  cache_hit: boolean
  policy_id?: string | null
}

export interface RuleRow {
  id: string
  name: string
  enabled: boolean
  priority: number
  phase: string
  match: Record<string, unknown>
  actions: Record<string, unknown>
  stop: boolean
  audit: boolean
  version: number
  created_at: string
  updated_at: string
}

export interface GroupRow {
  id: string
  name: string
  kind: string
  description?: string | null
  members: string[]
  created_at: string
  updated_at: string
}

export interface DnsPolicy {
  id: string
  name: string
  enabled: boolean
  priority: number
  match: Record<string, unknown>
  action: string
  params: Record<string, unknown>
  audit: boolean
  created_at: string
  updated_at: string
}

export interface CaSummary {
  id: string
  name: string
  kind: string
  source: string
  key_type?: string | null
  is_active: boolean
  has_private_key: boolean
  not_before: string
  not_after: string
  created_at: string
}

export interface HostCertSummary {
  id: string
  host: string
  usage: string
  name: string
  enabled: boolean
  not_before: string
  not_after: string
  created_at: string
  updated_at: string
}

export interface AuditRow {
  ts: string
  id: string
  actor: string
  action: string
  target?: string | null
  detail?: unknown
  client_ip?: string | null
}

export interface RetentionSettings {
  metadata_days: number
  body_days: number
  dns_days: number
  audit_days: number
  interval_secs: number
  enabled: boolean
}

export interface SettingsResponse {
  version: string
  restart_required?: boolean
  system?: Record<string, unknown>
  deployment: { mode: string; proxy_answer_ip?: string | null; egress_ip?: string | null }
  capture: {
    capture_max_bytes: number
    binary_capture_max_bytes: number
    binary_prefix_bytes: number
    binary_full_capture_types: string[]
    inspect_max_bytes: number
    rewrite_max_bytes: number
    stream_capture_max_bytes: number
    stream_preview_bytes: number
    preview_bytes: number
    max_decoded_bytes: number
    max_compression_ratio: number
    buffer_budget_bytes: number
    daily_quota_bytes: number
  }
  dns: {
    upstreams: string[]
    cache_size: number
    cache_min_ttl_secs: number
    cache_max_ttl_secs: number
    proxy_ttl_secs: number
  }
  retention: RetentionSettings
  auth: { session_days: number; cookie_secure: boolean }
  servers: Record<string, string>
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

interface ErrorBody {
  error?: string
}

let unauthorizedHandler: (() => void) | null = null

export function setUnauthorizedHandler(handler: () => void) {
  unauthorizedHandler = handler
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const response = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  })
  const skipUnauthorizedLogout =
    path === '/api/v1/auth/login' ||
    path === '/api/v1/auth/logout' ||
    path === '/api/v1/auth/me' ||
    path === '/api/v1/auth/password'
  if (response.status === 401 && !skipUnauthorizedLogout) {
    user.value = null
    authChecked.value = true
    unauthorizedHandler?.()
  }
  if (response.status === 204) {
    return undefined as T
  }
  const contentType = response.headers.get('content-type') ?? ''
  const body = contentType.includes('application/json') ? await response.json() : await response.text()
  if (!response.ok) {
    const message =
      typeof body === 'object' && body !== null && 'error' in body
        ? String((body as ErrorBody).error)
        : typeof body === 'string' && body
          ? body
          : `Request failed with status ${response.status}`
    throw new ApiError(response.status, localizeServerError(message, response.status))
  }
  return body as T
}

const user = ref<SessionUser | null>(null)
const authChecked = ref(false)

export const auth = {
  user,
  checked: authChecked,
  authenticated: computed(() => user.value !== null),
  async refresh(): Promise<SessionUser | null> {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        user.value = await api<SessionUser>('/api/v1/auth/me')
        authChecked.value = true
        return user.value
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) {
          user.value = null
          authChecked.value = true
          return null
        }
        if (attempt === 2) {
          user.value = null
          // Do not mark the check as complete on a network failure; the login
          // route can retry once the API is reachable again.
          authChecked.value = false
          return null
        }
        await new Promise((resolve) => window.setTimeout(resolve, 400 * (attempt + 1)))
      }
    }
    return null
  },
  async login(username: string, password: string) {
    const result = await api<{ user: SessionUser }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })
    user.value = await api<SessionUser>('/api/v1/auth/me').catch(() => result.user)
    authChecked.value = true
    return user.value
  },
  async logout() {
    try {
      await api('/api/v1/auth/logout', { method: 'POST' })
    } catch {
      // Clear the local session even if the API is unreachable.
    } finally {
      user.value = null
    }
  },
}

export async function downloadFile(path: string, filename?: string): Promise<void> {
  const response = await fetch(path, { credentials: 'same-origin' })
  if (response.status === 401 && !path.startsWith('/api/v1/auth/')) {
    user.value = null
    authChecked.value = true
    unauthorizedHandler?.()
  }
  if (!response.ok) {
    const contentType = response.headers.get('content-type') ?? ''
    const body = contentType.includes('application/json')
      ? await response.json()
      : await response.text()
    const message =
      typeof body === 'object' && body !== null && 'error' in body
        ? String((body as ErrorBody).error)
        : typeof body === 'string' && body
          ? body
          : `Download failed with status ${response.status}`
    throw new ApiError(response.status, localizeServerError(message, response.status))
  }
  const blob = await response.blob()
  const disposition = response.headers.get('content-disposition') ?? ''
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition)
  const target = filename || (match ? decodeURIComponent(match[1]) : 'download')
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = target
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}

export function queryString(params: Record<string, string | number | boolean | null | undefined>) {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value))
    }
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}
