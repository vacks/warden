import { ref } from 'vue'

import { api, type RuleRow } from './api'

const names = ref<Record<string, string>>({})
let pending: Promise<void> | null = null
let loaded = false
let generation = 0

export function useRuleNames() {
  if (!loaded && !pending) {
    const current = generation
    pending = api<RuleRow[]>('/api/v1/rules')
      .then((rows) => {
        if (current !== generation) return
        names.value = Object.fromEntries(rows.map((row) => [row.id, row.name]))
        loaded = true
      })
      .catch(() => {
        // Details still render; callers show a neutral fallback instead of IDs.
      })
      .finally(() => {
        if (current === generation) pending = null
      })
  }
  return names
}

export function invalidateRuleNames() {
  generation++
  loaded = false
  pending = null
  names.value = {}
}
