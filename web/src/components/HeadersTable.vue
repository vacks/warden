<script setup lang="ts">
import { computed, ref } from 'vue'
import { Copy, Eye, EyeOff, Search, ShieldOff } from '@lucide/vue'

import { copyText } from '../lib/clipboard'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

const props = withDefaults(
  defineProps<{
    headers?: Record<string, string[] | string> | null
    title?: string
    showSearch?: boolean
  }>(),
  { title: '', showSearch: true },
)

const { t } = useI18n()
const query = ref('')
const revealed = ref(false)
const sensitive = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)$/i

const rows = computed(() => {
  const source = props.headers || {}
  const result: { name: string; value: string; sensitive: boolean }[] = []
  for (const [name, value] of Object.entries(source)) {
    const values = Array.isArray(value) ? value : [String(value)]
    for (const item of values) {
      result.push({ name, value: String(item), sensitive: sensitive.test(name) })
    }
  }
  return result
})

const hasSensitive = computed(() => rows.value.some((row) => row.sensitive))
const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return rows.value
  return rows.value.filter(
    (row) => row.name.toLowerCase().includes(q) || row.value.toLowerCase().includes(q),
  )
})
const allText = computed(() => filtered.value.map((row) => `${row.name}: ${row.value}`).join('\n'))

function displayValue(row: { name: string; value: string; sensitive: boolean }) {
  if (!revealed.value && row.sensitive) return '••••••••••••••••'
  return row.value
}

async function copyAll() {
  try {
    if (!(await copyText(allText.value))) throw new Error('copy failed')
    toast.success(t('headers.copied'))
  } catch {
    toast.error(t('common.error'))
  }
}
</script>

<template>
  <div class="space-y-2">
    <div class="flex flex-wrap items-center gap-2">
      <span v-if="title" class="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">{{ title }}</span>
      <span class="pill bg-surface-2 text-muted">{{ rows.length }}</span>
      <div class="ml-auto flex flex-wrap items-center gap-1.5">
        <div v-if="showSearch && rows.length" class="relative">
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-3 w-3 -translate-y-1/2 text-muted" :stroke-width="1.8" />
          <input
            v-model="query"
            class="input w-[150px] pl-7 text-[11px]"
            :placeholder="t('headers.search')"
          />
        </div>
        <button
          v-if="hasSensitive"
          type="button"
          class="btn btn-ghost btn-sm"
          :title="revealed ? t('headers.hideSensitive') : t('headers.showSensitive')"
          @click="revealed = !revealed"
        >
          <component :is="revealed ? EyeOff : Eye" class="h-3.5 w-3.5" :stroke-width="1.8" />
          {{ revealed ? t('headers.hideSensitive') : t('headers.showSensitive') }}
        </button>
        <button type="button" class="btn btn-ghost btn-sm" :disabled="!filtered.length" @click="copyAll">
          <Copy class="h-3.5 w-3.5" :stroke-width="1.8" />
          {{ query.trim() ? t('headers.copyFiltered') : t('headers.copyAll') }}
        </button>
      </div>
    </div>

    <div v-if="filtered.length" class="overflow-hidden rounded-xl border border-line">
      <table class="w-full table-fixed border-collapse text-left">
        <colgroup>
          <col style="width: 34%" />
          <col style="width: 66%" />
        </colgroup>
        <tbody>
          <tr v-for="(row, index) in filtered" :key="`${row.name}-${index}`" class="border-b border-line/40 last:border-0">
            <td class="break-all bg-surface-2/45 px-3 py-2 align-top font-mono text-[11px] text-muted">
              <span class="flex items-start gap-1.5">
                <ShieldOff v-if="row.sensitive" class="mt-0.5 h-3 w-3 shrink-0 text-warning" :stroke-width="1.8" />
                <span>{{ row.name }}</span>
              </span>
            </td>
            <td class="break-all px-3 py-2 align-top font-mono text-[11.5px] text-text">{{ displayValue(row) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-else class="rounded-xl border border-line bg-surface-2/30 p-4 text-[11.5px] text-muted">
      {{ t('headers.empty') }}
      <span class="mt-1 block text-[10.5px]">{{ t('headers.emptyBody') }}</span>
    </div>
  </div>
</template>
