import { onMounted, ref } from 'vue'

export interface SystemInfo {
  version?: string
  mode?: string
  uptime_secs?: number
  egress_ip?: string | null
  proxy_answer_ip?: string | null
}

export function useSystemInfo() {
  const info = ref<SystemInfo | null>(null)
  const online = ref(false)

  onMounted(async () => {
    try {
      const response = await fetch('/api/v1/system/info')
      if (!response.ok) return
      info.value = (await response.json()) as SystemInfo
      online.value = true
    } catch {
      // The interface still renders with demo values if the API is starting.
    }
  })

  return { info, online }
}
