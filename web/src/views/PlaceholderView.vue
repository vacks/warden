<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { ArrowLeft, Sparkles } from '@lucide/vue'

import { useI18n } from '../lib/i18n'

const route = useRoute()
const { t } = useI18n()

const title = computed(() => t(String(route.meta.title ?? 'nav.dashboard')))
</script>

<template>
  <div class="mx-auto flex min-h-[70vh] max-w-2xl items-center justify-center">
    <section class="card soft-enter w-full p-6 text-center sm:p-14">
      <div class="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-soft text-accent-strong">
        <Sparkles class="h-6 w-6" :stroke-width="1.6" />
      </div>
      <p class="eyebrow mt-6">{{ title }}</p>
      <h1 class="mt-3 text-[26px] font-semibold leading-tight tracking-[-0.03em] text-text sm:text-[34px]">
        {{ t('placeholder.title') }}
      </h1>
      <p class="mx-auto mt-3 max-w-md text-[13px] leading-6 text-muted">
        {{ t('placeholder.subtitle') }}
      </p>
      <RouterLink to="/" class="btn btn-ghost mt-7">
        <ArrowLeft class="h-3.5 w-3.5" :stroke-width="1.8" />
        {{ t('placeholder.back') }}
      </RouterLink>
    </section>
  </div>
</template>
