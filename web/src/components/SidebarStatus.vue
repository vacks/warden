<script setup lang="ts">
import { useI18n } from '../lib/i18n'

const { t } = useI18n()
const version = __APP_VERSION__
</script>

<template>
  <div class="soft-fill rounded-2xl border border-line p-3.5">
    <div class="flex items-center gap-2 text-[12px] font-medium text-text">
      <span class="pulse-dot"></span>
      {{ t('status.online') }}
    </div>
    <p class="mt-1.5 text-[10px] uppercase tracking-[0.14em] text-muted">v{{ version }} · PostgreSQL</p>
    <div class="hairline mt-3"></div>
    <p class="mt-3 text-[11px] leading-5 text-muted">
      Proxy · DNS · Rules · Audit
      <br />
      {{ t('status.healthy') }}
    </p>
  </div>
</template>
