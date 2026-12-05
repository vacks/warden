<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ChevronRight, Languages, LockKeyhole, LogOut, Menu, Moon, Search, Settings, Sun } from '@lucide/vue'

import BrandMark from './BrandMark.vue'
import { api, auth } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useTheme } from '../lib/theme'

const emit = defineEmits<{ 'open-menu': [] }>()

const route = useRoute()
const router = useRouter()
const { t, locale, toggle: toggleLocale } = useI18n()
const { theme, toggle: toggleTheme } = useTheme()

const title = computed(() => t(String(route.meta.title ?? 'nav.dashboard')))
const mode = ref<'onDemand' | 'unified' | null>(null)
const online = ref<boolean | null>(null)
const modeLabel = computed(() => (mode.value ? t(`topbar.mode.${mode.value}`) : '—'))
const menuOpen = ref(false)
const search = ref('')
const user = auth.user
const initial = computed(() => (user.value?.username?.[0] ?? 'A').toUpperCase())

async function loadMode() {
  if (!user.value) return
  try {
    const data = await api<{ mode?: string }>('/api/v1/system/info')
    online.value = true
    if (data.mode === 'unified_egress') mode.value = 'unified'
    else if (data.mode === 'on_demand_proxy') mode.value = 'onDemand'
    else mode.value = null
  } catch {
    online.value = false
    // Keep the last known mode while the API is starting. api() handles 401s.
  }
}

let modeTimer: number | undefined

onMounted(() => {
  void loadMode()
  // Keep the badge in sync after a Warden restart or mode switch.
  modeTimer = window.setInterval(() => void loadMode(), 30_000)
})

onBeforeUnmount(() => {
  if (modeTimer !== undefined) window.clearInterval(modeTimer)
})

// On a hard refresh the shell mounts before the session check completes.
watch(user, (value) => {
  if (value) void loadMode()
})

function submitSearch() {
  const value = search.value.trim()
  if (!value) return
  router.push({ name: 'traffic', query: { q: value } })
  search.value = ''
}

async function logout() {
  menuOpen.value = false
  try {
    await auth.logout()
  } finally {
    await router.replace({ name: 'login' })
  }
}

function openSettings() {
  menuOpen.value = false
  router.push({ name: 'settings' })
}

function openPassword() {
  menuOpen.value = false
  router.push({ name: 'password' })
}
</script>

<template>
  <header class="topbar sticky top-0 z-20 flex h-[60px] items-center gap-2 border-b border-line px-3 sm:h-[68px] sm:gap-3 sm:px-6 lg:px-8">
    <div class="flex min-w-0 items-center gap-2 lg:hidden">
      <button
        type="button"
        class="icon-btn shrink-0"
        :aria-label="t('nav.open')"
        @click="emit('open-menu')"
      >
        <Menu class="h-4 w-4" :stroke-width="1.9" />
      </button>
      <BrandMark size="sm" />
      <span class="hidden truncate text-[12px] font-semibold tracking-[0.16em] min-[360px]:inline">WARDEN</span>
    </div>

    <div class="hidden min-w-0 items-center gap-2 text-[12px] sm:flex">
      <span class="text-muted">{{ t('topbar.workspace') }}</span>
      <ChevronRight class="h-3 w-3 text-muted" :stroke-width="1.7" />
      <span class="truncate font-medium text-text">{{ title }}</span>
    </div>

    <div class="ml-auto flex shrink-0 items-center gap-2">
      <form class="hidden h-8 w-56 items-center gap-2 rounded-xl border border-line bg-surface px-3 md:flex" @submit.prevent="submitSearch">
        <Search class="h-3.5 w-3.5 shrink-0 text-muted" :stroke-width="1.8" />
        <input
          v-model="search"
          class="w-full bg-transparent text-[12px] text-text outline-none placeholder:text-muted"
          :placeholder="t('topbar.search')"
          type="search"
        />
      </form>

      <span class="pill hidden border border-line bg-surface sm:inline-flex">
        <span
          class="h-1.5 w-1.5 rounded-full"
          :style="{ background: mode === 'unified' ? 'var(--warning)' : 'var(--accent)' }"
        ></span>
        <span class="text-muted">{{ modeLabel }}</span>
      </span>

      <span v-if="online !== null" class="pill hidden border border-line bg-surface lg:inline-flex">
        <span
          class="h-1.5 w-1.5 rounded-full"
          :style="{ background: online ? 'var(--accent)' : 'var(--warning)' }"
        ></span>
        <span class="text-muted">{{ t(online ? 'topbar.online' : 'topbar.offline') }}</span>
      </span>

      <button
        class="icon-btn w-auto gap-1.5 px-2.5"
        type="button"
        :title="t('topbar.language')"
        :aria-label="t('topbar.language')"
        @click="toggleLocale"
      >
        <Languages class="h-3.5 w-3.5" :stroke-width="1.8" />
        <span class="text-[10px] font-semibold uppercase">{{ locale === 'zh' ? 'EN' : '中' }}</span>
      </button>

      <button
        class="icon-btn"
        type="button"
        :title="t('topbar.theme')"
        :aria-label="t('topbar.theme')"
        @click="toggleTheme"
      >
        <Sun v-if="theme === 'dark'" class="h-4 w-4" :stroke-width="1.8" />
        <Moon v-else class="h-4 w-4" :stroke-width="1.8" />
      </button>

      <div class="relative">
        <button
          type="button"
          class="flex h-9 w-9 items-center justify-center rounded-xl bg-accent-soft text-[12px] font-semibold text-accent-strong"
          :aria-label="user?.username ?? 'Account'"
          @click="menuOpen = !menuOpen"
        >
          {{ initial }}
        </button>
        <Transition name="menu">
          <div
            v-if="menuOpen"
            class="absolute right-0 top-11 z-40 w-52 overflow-hidden rounded-2xl border border-line bg-surface p-1.5 shadow-lift"
          >
            <div class="px-2.5 py-2">
              <p class="truncate text-[12px] font-medium text-text">{{ user?.username ?? '—' }}</p>
              <p class="mt-0.5 text-[10px] text-muted">{{ user?.role ?? '' }}</p>
            </div>
            <div class="hairline my-1"></div>
            <button
              type="button"
              class="flex w-full items-center gap-2 rounded-xl px-2.5 py-2 text-left text-[12px] text-text hover:bg-surface-2"
              @click="openSettings"
            >
              <Settings class="h-3.5 w-3.5 text-muted" :stroke-width="1.8" />
              {{ t('nav.settings') }}
            </button>
            <button
              type="button"
              class="flex w-full items-center gap-2 rounded-xl px-2.5 py-2 text-left text-[12px] text-text hover:bg-surface-2"
              @click="openPassword"
            >
              <LockKeyhole class="h-3.5 w-3.5 text-muted" :stroke-width="1.8" />
              {{ t('settings.changePassword') }}
            </button>
            <button
              type="button"
              class="flex w-full items-center gap-2 rounded-xl px-2.5 py-2 text-left text-[12px] text-text hover:bg-surface-2"
              @click="logout"
            >
              <LogOut class="h-3.5 w-3.5 text-muted" :stroke-width="1.8" />
              {{ t('settings.logout') }}
            </button>
          </div>
        </Transition>
      </div>
    </div>
  </header>
</template>

<style scoped>
.menu-enter-active,
.menu-leave-active {
  transition: opacity 140ms ease, transform 140ms ease;
}
.menu-enter-from,
.menu-leave-to {
  opacity: 0;
  transform: translateY(-4px) scale(0.98);
}
</style>
