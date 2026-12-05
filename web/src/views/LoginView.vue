<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ArrowRight, Eye, EyeOff, Languages, LockKeyhole, Moon, ShieldCheck, Sun, UserRound } from '@lucide/vue'

import BrandMark from '../components/BrandMark.vue'
import { ApiError, auth } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useTheme } from '../lib/theme'

const router = useRouter()
const route = useRoute()
const webVersion = __APP_VERSION__
const serverVersion = ref('')
const version = computed(() => serverVersion.value || webVersion)
const { t, locale, toggle: toggleLocale } = useI18n()
const { theme, toggle: toggleTheme } = useTheme()

const username = ref('admin')
const password = ref('')
const showPassword = ref(false)
const submitting = ref(false)
const error = ref('')
const hint = computed(() => t('login.defaultHint'))

onMounted(async () => {
  try {
    const response = await fetch('/healthz')
    if (!response.ok) return
    const info = (await response.json()) as { version?: string }
    if (info.version) serverVersion.value = info.version
  } catch {
    // Fall back to the web build version when the API is unavailable.
  }
})

async function submit() {
  if (submitting.value) return
  error.value = ''
  submitting.value = true
  try {
    await auth.login(username.value.trim(), password.value)
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/'
    await router.replace(redirect.startsWith('/') ? redirect : '/')
  } catch (cause) {
    error.value = cause instanceof ApiError && cause.status !== 401 ? cause.message : t('login.failed')
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen items-stretch bg-bg">
    <section class="relative hidden w-[46%] max-w-[720px] flex-col justify-between overflow-hidden p-10 text-white lg:flex xl:p-14">
      <div class="login-hero absolute inset-0"></div>
      <div class="relative z-10 flex items-center gap-3">
        <span class="flex h-11 w-11 items-center justify-center rounded-2xl border border-white/25 bg-white/15">
          <ShieldCheck class="h-5 w-5" :stroke-width="1.9" />
        </span>
        <div>
          <p class="text-[16px] font-semibold tracking-[0.2em]">WARDEN</p>
          <p class="mt-0.5 text-[10px] text-white/70">{{ t('brand.tagline') }}</p>
        </div>
      </div>

      <div class="relative z-10 max-w-[440px]">
        <p class="text-[10px] font-semibold uppercase tracking-[0.24em] text-white/65">{{ t('login.eyebrow') }}</p>
        <h2 class="mt-3 text-[40px] font-semibold leading-[1.1] tracking-[-0.035em]">
          {{ t('dashboard.title') }}
        </h2>
        <p class="mt-3 max-w-sm text-[13px] leading-6 text-white/75">{{ t('dashboard.subtitle') }}</p>
        <div class="mt-8 grid max-w-sm grid-cols-3 gap-3">
          <span class="login-chip">HTTP/2</span>
          <span class="login-chip">DNS</span>
          <span class="login-chip">MITM</span>
          <span class="login-chip">Rules</span>
          <span class="login-chip">Audit</span>
          <span class="login-chip">L4 Relay</span>
        </div>
      </div>

      <p class="relative z-10 text-[10px] tracking-[0.14em] text-white/55">v{{ version }} · NAS AUDIT GATEWAY</p>
    </section>

    <section class="flex flex-1 flex-col">
      <header class="flex h-[68px] items-center justify-end gap-2 px-4 sm:px-8">
        <button type="button" class="icon-btn" :aria-label="t('topbar.language')" @click="toggleLocale">
          <Languages class="h-4 w-4" :stroke-width="1.8" />
          <span class="text-[9px] font-semibold uppercase">{{ locale === 'zh' ? 'EN' : '中' }}</span>
        </button>
        <button type="button" class="icon-btn" :aria-label="t('topbar.theme')" @click="toggleTheme">
          <Sun v-if="theme === 'dark'" class="h-4 w-4" :stroke-width="1.8" />
          <Moon v-else class="h-4 w-4" :stroke-width="1.8" />
        </button>
      </header>

      <main class="flex flex-1 items-center justify-center px-4 pb-12">
        <div class="w-full max-w-[400px] soft-enter">
          <div class="mb-6 flex items-center gap-3 lg:hidden">
            <BrandMark />
            <div>
              <p class="text-[15px] font-semibold tracking-[0.18em] text-text">WARDEN</p>
              <p class="text-[10px] text-muted">{{ t('brand.tagline') }}</p>
            </div>
          </div>

          <p class="eyebrow">{{ t('login.eyebrow') }}</p>
          <h1 class="mt-2 text-[32px] font-semibold tracking-[-0.035em] text-text">{{ t('login.title') }}</h1>
          <p class="mt-2 text-[12px] leading-5 text-muted">{{ t('login.subtitle') }}</p>

          <form class="mt-7 space-y-4" @submit.prevent="submit">
            <label class="block">
              <span class="field-label">{{ t('login.username') }}</span>
              <span class="relative block">
                <UserRound class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" :stroke-width="1.8" />
                <input
                  v-model="username"
                  class="input pl-9"
                  autocomplete="username"
                  autocapitalize="none"
                  spellcheck="false"
                  required
                />
              </span>
            </label>

            <label class="block">
              <span class="field-label">{{ t('login.password') }}</span>
              <span class="relative block">
                <LockKeyhole class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" :stroke-width="1.8" />
                <input
                  v-model="password"
                  class="input px-9"
                  :type="showPassword ? 'text' : 'password'"
                  autocomplete="current-password"
                  :aria-label="t('login.password')"
                  required
                />
                <button
                  type="button"
                  class="absolute right-2 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-lg text-muted hover:text-text"
                  :aria-label="showPassword ? t('login.hidePassword') : t('login.showPassword')"
                  @click="showPassword = !showPassword"
                >
                  <EyeOff v-if="showPassword" class="h-4 w-4" :stroke-width="1.8" />
                  <Eye v-else class="h-4 w-4" :stroke-width="1.8" />
                </button>
              </span>
            </label>

            <p v-if="error" class="error-banner">{{ error }}</p>

            <button type="submit" class="btn btn-primary h-11 w-full" :disabled="submitting">
              <span>{{ submitting ? t('login.submitting') : t('login.submit') }}</span>
              <ArrowRight v-if="!submitting" class="h-4 w-4" :stroke-width="1.9" />
            </button>
          </form>

          <p class="mt-5 rounded-xl border border-line bg-surface-2 px-3 py-2 text-[10px] leading-5 text-muted">
            {{ hint }}
          </p>
          <p class="mt-4 flex items-center justify-center gap-1.5 text-[10px] text-muted">
            <ShieldCheck class="h-3 w-3" :stroke-width="1.8" />
            {{ t('login.footer') }}
          </p>
        </div>
      </main>
    </section>
  </div>
</template>

<style scoped>
.login-hero {
  background:
    radial-gradient(620px 420px at 82% -8%, rgba(255, 255, 255, 0.18), transparent 62%),
    radial-gradient(520px 380px at 8% 108%, rgba(20, 184, 166, 0.35), transparent 62%),
    linear-gradient(145deg, #0f766e 0%, #0e7490 42%, #3b55d9 100%);
}
.login-hero::after {
  content: '';
  position: absolute;
  right: -120px;
  top: -140px;
  width: 460px;
  height: 460px;
  border-radius: 999px;
  border: 1px solid rgba(255, 255, 255, 0.16);
  box-shadow:
    0 0 0 56px rgba(255, 255, 255, 0.06),
    0 0 0 132px rgba(255, 255, 255, 0.035);
}
.login-chip {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 10px;
  border: 1px solid rgba(255, 255, 255, 0.18);
  background: rgba(255, 255, 255, 0.12);
  padding: 7px 8px;
  font-size: 10px;
  font-weight: 500;
  letter-spacing: 0.04em;
  color: rgba(255, 255, 255, 0.82);
}
</style>
