<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { CalendarRange, ChevronLeft, ChevronRight } from '@lucide/vue'

import { useI18n } from '../lib/i18n'

const props = defineProps<{
  since: string
  until: string
}>()

const emit = defineEmits<{
  change: [value: { since: string; until: string }]
}>()

const { t, locale } = useI18n()
const root = ref<HTMLElement | null>(null)
const open = ref(false)
const activeField = ref<'start' | 'end'>('start')
const draftStart = ref<Date | null>(null)
const draftEnd = ref<Date | null>(null)
const month = ref(startOfMonth(new Date()))

const hours = Array.from({ length: 24 }, (_, index) => index)
const minutes = Array.from({ length: 60 }, (_, index) => index)

function pad(value: number): string {
  return String(value).padStart(2, '0')
}

function parseLocal(value: string): Date | null {
  if (!value) return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

function formatLocal(date: Date | null): string {
  if (!date) return ''
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatDateTime(date: Date | null): string {
  if (!date) return ''
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatDate(date: Date | null): string {
  if (!date) return ''
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

function startOfMonth(date: Date): Date {
  return new Date(date.getFullYear(), date.getMonth(), 1)
}

function addDays(date: Date, days: number): Date {
  const next = new Date(date)
  next.setDate(next.getDate() + days)
  return next
}

function sameDay(left: Date | null, right: Date | null): boolean {
  return !!left && !!right && left.getFullYear() === right.getFullYear() && left.getMonth() === right.getMonth() && left.getDate() === right.getDate()
}

function dayStart(date: Date): number {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime()
}

const label = computed(() => {
  const start = parseLocal(props.since)
  const end = parseLocal(props.until)
  if (!start && !end) return t('dateRange.allTime')
  if (start && end) return `${formatDateTime(start)} → ${formatDateTime(end)}`
  if (start) return `${formatDateTime(start)} →`
  return `→ ${formatDateTime(end)}`
})

const calendarDays = computed(() => {
  const first = startOfMonth(month.value)
  const offset = (first.getDay() + 6) % 7
  const gridStart = addDays(first, -offset)
  return Array.from({ length: 42 }, (_, index) => {
    const date = addDays(gridStart, index)
    return {
      date,
      inMonth: date.getMonth() === month.value.getMonth(),
      today: sameDay(date, new Date()),
      start: sameDay(date, draftStart.value),
      end: sameDay(date, draftEnd.value),
      inRange:
        !!draftStart.value &&
        !!draftEnd.value &&
        dayStart(date) >= dayStart(draftStart.value) &&
        dayStart(date) <= dayStart(draftEnd.value),
    }
  })
})

const monthLabel = computed(() =>
  new Intl.DateTimeFormat(locale.value === 'zh' ? 'zh-CN' : 'en-US', {
    month: 'long',
    year: 'numeric',
  }).format(month.value),
)

const weekdays = computed(() => {
  const formatter = new Intl.DateTimeFormat(locale.value === 'zh' ? 'zh-CN' : 'en-US', {
    weekday: 'short',
  })
  const monday = new Date(2024, 0, 1)
  return Array.from({ length: 7 }, (_, index) => formatter.format(addDays(monday, index)))
})

const startHour = computed(() => draftStart.value?.getHours() ?? 0)
const startMinute = computed(() => draftStart.value?.getMinutes() ?? 0)
const endHour = computed(() => draftEnd.value?.getHours() ?? 23)
const endMinute = computed(() => draftEnd.value?.getMinutes() ?? 59)

function openPicker() {
  draftStart.value = parseLocal(props.since)
  draftEnd.value = parseLocal(props.until)
  month.value = startOfMonth(draftStart.value || new Date())
  activeField.value = 'start'
  open.value = true
}

function closePicker() {
  open.value = false
}

function togglePicker() {
  if (open.value) closePicker()
  else openPicker()
}

function pickDay(date: Date) {
  const target = activeField.value
  if (target === 'start') {
    const base = draftStart.value
    const next = new Date(
      date.getFullYear(),
      date.getMonth(),
      date.getDate(),
      base?.getHours() ?? 0,
      base?.getMinutes() ?? 0,
      0,
      0,
    )
    if (draftEnd.value && next > draftEnd.value) draftEnd.value = null
    draftStart.value = next
    activeField.value = 'end'
    return
  }
  if (!draftStart.value) {
    draftStart.value = new Date(date.getFullYear(), date.getMonth(), date.getDate(), 0, 0, 0, 0)
    activeField.value = 'end'
    return
  }
  const base = draftEnd.value
  const next = new Date(
    date.getFullYear(),
    date.getMonth(),
    date.getDate(),
    base?.getHours() ?? 23,
    base?.getMinutes() ?? 59,
    0,
    0,
  )
  if (next < draftStart.value) {
    draftEnd.value = draftStart.value
    draftStart.value = next
  } else {
    draftEnd.value = next
  }
}

function setTime(field: 'start' | 'end', part: 'hour' | 'minute', raw: string) {
  const value = Number(raw)
  if (!Number.isFinite(value)) return
  const current = field === 'start' ? draftStart.value : draftEnd.value
  if (!current) return
  const next = new Date(current)
  if (part === 'hour') next.setHours(value)
  else next.setMinutes(value)
  next.setSeconds(0, 0)
  if (field === 'start') draftStart.value = next
  else draftEnd.value = next
}

function shiftMonth(delta: number) {
  month.value = new Date(month.value.getFullYear(), month.value.getMonth() + delta, 1)
}

function applyPreset(kind: 'today' | 'hour' | 'day' | 'week' | 'all') {
  const now = new Date()
  if (kind === 'all') {
    draftStart.value = null
    draftEnd.value = null
    return
  }
  if (kind === 'today') {
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0, 0)
    const end = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 23, 59, 0, 0)
    draftStart.value = start
    draftEnd.value = end
    month.value = startOfMonth(start)
    return
  }
  const amount = kind === 'hour' ? 60 * 60 * 1000 : kind === 'day' ? 24 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000
  const start = new Date(now.getTime() - amount)
  start.setSeconds(0, 0)
  const end = new Date(now)
  end.setSeconds(0, 0)
  draftStart.value = start
  draftEnd.value = end
  month.value = startOfMonth(start)
}

function apply() {
  let start = draftStart.value
  let end = draftEnd.value
  if (start && end && start > end) {
    const previous = start
    start = end
    end = previous
  }
  emit('change', { since: formatLocal(start), until: formatLocal(end) })
  closePicker()
}

function onDocumentPointer(event: MouseEvent) {
  if (!open.value || !root.value) return
  if (!root.value.contains(event.target as Node)) closePicker()
}

function onKey(event: KeyboardEvent) {
  if (event.key === 'Escape' && open.value) closePicker()
}

onMounted(() => {
  document.addEventListener('mousedown', onDocumentPointer)
  window.addEventListener('keydown', onKey)
})

onBeforeUnmount(() => {
  document.removeEventListener('mousedown', onDocumentPointer)
  window.removeEventListener('keydown', onKey)
})
</script>

<template>
  <div ref="root" class="relative shrink-0">
    <button
      type="button"
      class="btn btn-ghost btn-sm h-8 w-[260px] max-w-full justify-start gap-2 px-2.5 text-[11px]"
      :class="open ? 'border-accent/40 bg-accent-soft text-accent-strong' : ''"
      :title="label"
      :aria-label="t('dateRange.title')"
      @click="togglePicker"
    >
      <CalendarRange class="h-3.5 w-3.5 shrink-0" :stroke-width="1.8" />
      <span class="truncate">{{ label }}</span>
    </button>

    <div
      v-if="open"
      class="scroll-thin absolute left-0 top-full z-50 mt-2 max-h-[min(70vh,540px)] w-[min(92vw,400px)] overflow-y-auto rounded-2xl border border-line bg-surface p-3 shadow-lift sm:left-auto sm:right-0"
      role="dialog"
      aria-modal="false"
      :aria-label="t('dateRange.title')"
    >
      <div class="flex flex-wrap gap-1">
        <button type="button" class="btn btn-ghost btn-sm" @click="applyPreset('today')">{{ t('dateRange.today') }}</button>
        <button type="button" class="btn btn-ghost btn-sm" @click="applyPreset('hour')">{{ t('dateRange.lastHour') }}</button>
        <button type="button" class="btn btn-ghost btn-sm" @click="applyPreset('day')">{{ t('dateRange.last24h') }}</button>
        <button type="button" class="btn btn-ghost btn-sm" @click="applyPreset('week')">{{ t('dateRange.last7d') }}</button>
        <button type="button" class="btn btn-ghost btn-sm" @click="applyPreset('all')">{{ t('dateRange.all') }}</button>
      </div>

      <div class="mt-3 grid grid-cols-2 gap-2">
        <button
          type="button"
          class="rounded-xl border p-2 text-left transition"
          :class="activeField === 'start' ? 'border-accent/50 bg-accent-soft/60' : 'border-line bg-surface-2/30'"
          @click="activeField = 'start'"
        >
          <p class="text-[10px] text-muted">{{ t('dateRange.start') }}</p>
          <p class="mt-0.5 font-mono text-[11px] text-text">{{ formatDate(draftStart) || t('dateRange.pickDate') }}</p>
          <div class="mt-1.5 flex items-center gap-1">
            <select
              class="select h-8 min-w-0 flex-1 px-1 py-0 text-[10.5px]"
              :value="startHour"
              :disabled="!draftStart"
              :aria-label="t('dateRange.startHour')"
              @change="setTime('start', 'hour', ($event.target as HTMLSelectElement).value)"
            >
              <option v-for="hour in hours" :key="hour" :value="hour">{{ pad(hour) }}</option>
            </select>
            <span class="text-muted">:</span>
            <select
              class="select h-8 min-w-0 flex-1 px-1 py-0 text-[10.5px]"
              :value="startMinute"
              :disabled="!draftStart"
              :aria-label="t('dateRange.startMinute')"
              @change="setTime('start', 'minute', ($event.target as HTMLSelectElement).value)"
            >
              <option v-for="minute in minutes" :key="minute" :value="minute">{{ pad(minute) }}</option>
            </select>
          </div>
        </button>

        <button
          type="button"
          class="rounded-xl border p-2 text-left transition"
          :class="activeField === 'end' ? 'border-accent/50 bg-accent-soft/60' : 'border-line bg-surface-2/30'"
          @click="activeField = 'end'"
        >
          <p class="text-[10px] text-muted">{{ t('dateRange.end') }}</p>
          <p class="mt-0.5 font-mono text-[11px] text-text">{{ formatDate(draftEnd) || t('dateRange.pickDate') }}</p>
          <div class="mt-1.5 flex items-center gap-1">
            <select
              class="select h-8 min-w-0 flex-1 px-1 py-0 text-[10.5px]"
              :value="endHour"
              :disabled="!draftEnd"
              :aria-label="t('dateRange.endHour')"
              @change="setTime('end', 'hour', ($event.target as HTMLSelectElement).value)"
            >
              <option v-for="hour in hours" :key="hour" :value="hour">{{ pad(hour) }}</option>
            </select>
            <span class="text-muted">:</span>
            <select
              class="select h-8 min-w-0 flex-1 px-1 py-0 text-[10.5px]"
              :value="endMinute"
              :disabled="!draftEnd"
              :aria-label="t('dateRange.endMinute')"
              @change="setTime('end', 'minute', ($event.target as HTMLSelectElement).value)"
            >
              <option v-for="minute in minutes" :key="minute" :value="minute">{{ pad(minute) }}</option>
            </select>
          </div>
        </button>
      </div>

      <div class="mt-2 rounded-xl border border-line p-2">
        <div class="flex items-center justify-between">
          <button type="button" class="btn btn-ghost btn-sm h-7 w-7 p-0" :aria-label="t('dateRange.prevMonth')" @click="shiftMonth(-1)">
            <ChevronLeft class="h-3.5 w-3.5" :stroke-width="1.8" />
          </button>
          <span class="text-[11.5px] font-medium text-text">{{ monthLabel }}</span>
          <button type="button" class="btn btn-ghost btn-sm h-7 w-7 p-0" :aria-label="t('dateRange.nextMonth')" @click="shiftMonth(1)">
            <ChevronRight class="h-3.5 w-3.5" :stroke-width="1.8" />
          </button>
        </div>
        <div class="mt-1 grid grid-cols-7 gap-0.5 text-center text-[9.5px] text-muted">
          <span v-for="weekday in weekdays" :key="weekday" class="py-1">{{ weekday }}</span>
        </div>
        <div class="grid grid-cols-7 gap-0.5">
          <button
            v-for="day in calendarDays"
            :key="day.date.toISOString()"
            type="button"
            class="relative flex h-7 items-center justify-center rounded-lg font-mono text-[10.5px] transition"
            :class="[
              day.inMonth ? 'text-text' : 'text-muted/45',
              day.inRange && !day.start && !day.end ? 'bg-accent-soft/70' : '',
              day.start || day.end ? 'bg-accent font-semibold text-white' : 'hover:bg-surface-2',
              day.today && !day.start && !day.end ? 'ring-1 ring-accent/40' : '',
            ]"
            @click="pickDay(day.date)"
          >
            {{ day.date.getDate() }}
          </button>
        </div>
      </div>

      <div class="mt-3 flex items-center justify-end gap-2 border-t border-line pt-2">
        <button type="button" class="btn btn-ghost btn-sm" @click="closePicker">{{ t('dateRange.cancel') }}</button>
        <button type="button" class="btn btn-primary btn-sm" @click="apply">{{ t('dateRange.apply') }}</button>
      </div>
    </div>
  </div>
</template>
