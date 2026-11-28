import { ref } from 'vue'

import { api, type RuleRow } from './api'

const names = ref<Record<string, string>>({})
let pending: Promise<void> | null = null
let loaded = false

export function useRuleNames() {
  if (!loaded && !pending) {
    pending = api<RuleRow[]>('/api/v1/rules')
      .then((rows) => {
        names.value = Object.fromEntries(rows.map((row) => [row.id, row.name]))
        loaded = true
      })
      .catch(() => {
        // Details still render; callers show a neutral fallback instead of IDs.
      })
      .finally(() => {
        pending = null
      })
  }
  return names
}
