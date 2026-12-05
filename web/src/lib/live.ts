import { computed, ref, shallowRef } from 'vue'

import { api, type LiveState, type LiveTransactionRow } from './api'

const MAX_ROWS = 5000
const INITIAL_ROWS = 1000
const RESYNC_ROWS = 1000

const rows = shallowRef<LiveTransactionRow[]>([])
const connected = ref(false)
const connecting = ref(false)
const paused = ref(false)
const sent = ref(0)
const dropped = ref(0)
const active = ref(0)
const subscribers = ref(0)
const newCount = ref(0)
const lastError = ref('')
const loaded = ref(false)
const windowMax = ref(MAX_ROWS)

let socket: WebSocket | null = null
let reconnectTimer: number | undefined
let backgroundTimer: number | undefined
let manualClose = false
let attempt = 0
let clearedThrough = 0
let initialPromise: Promise<void> | null = null
let authProbed = false

const stateRank: Record<LiveState, number> = {
  received: 0,
  upstream: 1,
  responding: 2,
  done: 3,
  error: 4,
}

function compareRows(left: LiveTransactionRow, right: LiveTransactionRow): number {
  const leftTs = Date.parse(left.ts)
  const rightTs = Date.parse(right.ts)
  if (leftTs !== rightTs) return rightTs - leftTs
  return right.id.localeCompare(left.id)
}

function applyBatch(batch: LiveTransactionRow[]) {
  if (!batch.length) return
  const list = rows.value.slice()
  const index = new Map<string, number>()
  list.forEach((row, position) => index.set(row.id, position))
  let added = 0
  let touched = false
  for (const row of batch) {
    if (clearedThrough && Date.parse(row.ts) <= clearedThrough) continue
    const existing = index.get(row.id)
    if (existing === undefined) {
      list.push(row)
      index.set(row.id, list.length - 1)
      added++
      touched = true
      continue
    }
    const previous = list[existing]
    if (stateRank[row.state] >= stateRank[previous.state]) {
      list[existing] = row
      touched = true
    }
  }
  if (!touched) return
  if (added) list.sort(compareRows)
  rows.value = list.slice(0, MAX_ROWS)
  newCount.value += added
}

function mergeRecent(items: LiveTransactionRow[], replace: boolean) {
  const base = replace
    ? rows.value.filter((row) => row.state !== 'done' && row.state !== 'error')
    : rows.value
  const map = new Map<string, LiveTransactionRow>()
  for (const row of base) map.set(row.id, row)
  for (const row of items) {
    if (clearedThrough && Date.parse(row.ts) <= clearedThrough) continue
    const previous = map.get(row.id)
    if (!previous || stateRank[row.state] >= stateRank[previous.state]) {
      map.set(row.id, row)
    }
  }
  const list = [...map.values()].sort(compareRows).slice(0, MAX_ROWS)
  if (replace) newCount.value = 0
  rows.value = list
}

async function syncRecent(limit = INITIAL_ROWS, replace = false) {
  try {
    const response = await api<{ items: LiveTransactionRow[] }>(
      `/api/v1/live/recent?limit=${limit}`,
    )
    if (paused.value && !replace) return
    mergeRecent(response.items || [], replace)
    loaded.value = true
  } catch (cause) {
    lastError.value = cause instanceof Error ? cause.message : String(cause)
  }
}

async function initialLoad() {
  if (loaded.value) return
  if (initialPromise) return initialPromise
  initialPromise = (async () => {
    await syncRecent(INITIAL_ROWS, true)
    window.clearTimeout(backgroundTimer)
    backgroundTimer = window.setTimeout(() => void syncRecent(MAX_ROWS, false), 900)
  })().finally(() => {
    initialPromise = null
  })
  return initialPromise
}

function handleMessage(raw: MessageEvent) {
  let message: {
    type?: string
    data?: Record<string, unknown> & { active?: LiveTransactionRow[] }
  }
  try {
    message = JSON.parse(String(raw.data))
  } catch {
    return
  }
  switch (message.type) {
    case 'hello':
    case 'resync':
      if (message.data?.active?.length) applyBatch(message.data.active)
      if (message.type === 'resync') void syncRecent(RESYNC_ROWS, false)
      break
    case 'events':
      if (Array.isArray(message.data)) applyBatch(message.data as unknown as LiveTransactionRow[])
      break
    case 'stats': {
      const data = message.data || {}
      if (typeof data.sent === 'number') sent.value = data.sent
      if (typeof data.dropped === 'number') dropped.value = data.dropped
      if (typeof data.active === 'number') active.value = data.active
      if (typeof data.subscribers === 'number') subscribers.value = data.subscribers
      break
    }
    case 'paused':
      paused.value = true
      break
    case 'error':
      lastError.value = String((message.data as { message?: string } | undefined)?.message || 'live stream error')
      break
    default:
      break
  }
}

function scheduleReconnect() {
  window.clearTimeout(reconnectTimer)
  attempt++
  if (attempt >= 2 && !authProbed) {
    authProbed = true
    // A failed WebSocket handshake can mean the session expired. Probing a
    // protected endpoint lets api() redirect to the login page.
    void api('/api/v1/system/info').catch(() => {})
  }
  const delay = Math.min(10_000, 800 * 1.6 ** Math.min(attempt, 6))
  reconnectTimer = window.setTimeout(() => connect(), delay)
}

function connect() {
  if (socket && socket.readyState <= WebSocket.OPEN) return
  manualClose = false
  connecting.value = true
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:'
  const ws = new WebSocket(`${scheme}//${location.host}/api/v1/live`)
  socket = ws
  ws.onopen = () => {
    if (socket !== ws) return
    connected.value = true
    connecting.value = false
    lastError.value = ''
    attempt = 0
    authProbed = false
    if (paused.value) ws.send(JSON.stringify({ type: 'pause' }))
    if (loaded.value) {
      void syncRecent(MAX_ROWS, false)
    } else {
      void initialLoad()
    }
  }
  ws.onmessage = (event) => {
    if (socket === ws) handleMessage(event)
  }
  ws.onerror = () => {
    if (socket === ws) lastError.value = 'live stream error'
  }
  ws.onclose = () => {
    if (socket !== ws) return
    connected.value = false
    connecting.value = false
    socket = null
    if (manualClose) return
    scheduleReconnect()
  }
}

function disconnect() {
  manualClose = true
  window.clearTimeout(reconnectTimer)
  window.clearTimeout(backgroundTimer)
  if (socket) {
    socket.close()
    socket = null
  }
  connected.value = false
  connecting.value = false
}

function pause() {
  paused.value = true
  if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'pause' }))
}

function resume() {
  paused.value = false
  if (socket?.readyState === WebSocket.OPEN) {
    // The server replies to resume with a resync containing the active set.
    socket.send(JSON.stringify({ type: 'resume' }))
  } else {
    connect()
    void syncRecent(MAX_ROWS, false)
  }
}

function clear() {
  if (rows.value.length) {
    const newest = Date.parse(rows.value[0].ts)
    if (!Number.isNaN(newest)) clearedThrough = newest
  }
  rows.value = []
  newCount.value = 0
}

function markSeen() {
  newCount.value = 0
}

function reset() {
  rows.value = []
  loaded.value = false
  paused.value = false
  sent.value = 0
  dropped.value = 0
  active.value = 0
  subscribers.value = 0
  newCount.value = 0
  lastError.value = ''
  clearedThrough = 0
}

function reconnect() {
  lastError.value = ''
  attempt = 0
  if (socket) {
    manualClose = true
    socket.close()
    socket = null
  }
  manualClose = false
  connect()
}

export function useLive() {
  return {
    rows,
    connected,
    connecting,
    paused,
    sent,
    dropped,
    active,
    subscribers,
    newCount,
    lastError,
    loaded,
    windowMax,
    isPaused: computed(() => paused.value),
    connect,
    disconnect,
    pause,
    resume,
    clear,
    markSeen,
    reset,
    reconnect,
    initialLoad,
    syncRecent,
  }
}
