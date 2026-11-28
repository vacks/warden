import { ref, watch } from 'vue'

export type Theme = 'light' | 'dark'

const storageKey = 'warden-theme'

function initialTheme(): Theme {
  const stored = localStorage.getItem(storageKey)
  if (stored === 'light' || stored === 'dark') return stored
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

const theme = ref<Theme>(initialTheme())

function apply(value: Theme) {
  const root = document.documentElement
  root.classList.toggle('dark', value === 'dark')
  root.style.colorScheme = value
  localStorage.setItem(storageKey, value)

  const meta = document.querySelector('meta[name="theme-color"]')
  if (meta) meta.setAttribute('content', value === 'dark' ? '#0f1110' : '#f7f6f2')
}

watch(theme, apply, { immediate: true })

export function useTheme() {
  return {
    theme,
    setTheme(value: Theme) {
      theme.value = value
    },
    toggle() {
      theme.value = theme.value === 'dark' ? 'light' : 'dark'
    },
  }
}
