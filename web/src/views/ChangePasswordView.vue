<script setup lang="ts">
import { ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ArrowLeft, LockKeyhole, Save } from '@lucide/vue'

import PageHeader from '../components/PageHeader.vue'
import { ApiError, api, auth } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { toast } from '../lib/toast'

const router = useRouter()
const { t } = useI18n()
const user = auth.user
const form = ref({ current_password: '', new_password: '', confirm_password: '' })
const saving = ref(false)
const error = ref('')

watch(
  form,
  () => {
    if (error.value) error.value = ''
  },
  { deep: true },
)

async function submit() {
  if (saving.value) return
  error.value = ''
  if (form.value.new_password !== form.value.confirm_password) {
    error.value = t('settings.passwordMismatch')
    return
  }
  saving.value = true
  try {
    await api('/api/v1/auth/password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: form.value.current_password,
        new_password: form.value.new_password,
      }),
    })
    toast.success(t('settings.passwordChanged'))
    try {
      await auth.logout()
    } finally {
      await router.replace({ name: 'login' })
    }
  } catch (cause) {
    error.value = cause instanceof ApiError ? cause.message : t('common.error')
  } finally {
    saving.value = false
  }
}

function backToSettings() {
  router.push({ name: 'settings' })
}
</script>

<template>
  <div class="mx-auto max-w-[620px]">
    <PageHeader
      :eyebrow="t('nav.system')"
      :title="t('settings.changePassword')"
      :subtitle="t('settings.passwordSubtitle')"
    >
      <template #actions>
        <button type="button" class="btn btn-ghost btn-sm" @click="backToSettings">
          <ArrowLeft class="h-3.5 w-3.5" :stroke-width="1.8" />
          {{ t('settings.backToSettings') }}
        </button>
      </template>
    </PageHeader>

    <p v-if="error" class="error-banner mb-3">{{ error }}</p>

    <section class="card p-5 sm:p-6">
      <header class="flex items-center gap-3 border-b border-line pb-4">
        <span class="flex h-9 w-9 items-center justify-center rounded-xl bg-accent-soft text-accent-strong">
          <LockKeyhole class="h-4 w-4" :stroke-width="1.8" />
        </span>
        <div class="min-w-0">
          <h2 class="text-[14px] font-semibold text-text">{{ t('settings.changePassword') }}</h2>
          <p class="mt-0.5 text-[10px] text-muted">{{ user?.username ?? 'admin' }}</p>
        </div>
      </header>

      <form class="mt-5 space-y-4" @submit.prevent="submit">
        <label class="block">
          <span class="field-label">{{ t('settings.currentPassword') }}</span>
          <input
            v-model="form.current_password"
            type="password"
            autocomplete="current-password"
            class="input"
            required
          />
        </label>
        <label class="block">
          <span class="field-label">{{ t('settings.newPassword') }}</span>
          <input
            v-model="form.new_password"
            type="password"
            autocomplete="new-password"
            minlength="8"
            class="input"
            required
          />
        </label>
        <label class="block">
          <span class="field-label">{{ t('settings.confirmPassword') }}</span>
          <input
            v-model="form.confirm_password"
            type="password"
            autocomplete="new-password"
            minlength="8"
            class="input"
            required
          />
        </label>

        <div class="rounded-xl border border-line bg-surface-2/40 px-3 py-2.5 text-[10px] leading-5 text-muted">
          {{ t('settings.passwordHint') }}
        </div>

        <button type="submit" class="btn btn-primary w-full" :disabled="saving">
          <Save class="h-4 w-4" :stroke-width="1.8" />
          {{ saving ? t('common.saving') : t('common.save') }}
        </button>
      </form>
    </section>
  </div>
</template>
