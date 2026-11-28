<script setup lang="ts">
import { RouterLink } from 'vue-router'

import BrandMark from './BrandMark.vue'
import { useI18n } from '../lib/i18n'
import { navGroups } from '../lib/nav'

const { t } = useI18n()
</script>

<template>
  <aside class="sidebar hidden w-[252px] shrink-0 border-r border-line px-4 py-5 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col">
    <div class="flex items-center gap-3 px-1">
      <BrandMark />
      <div class="min-w-0">
        <p class="text-[15px] font-semibold tracking-[0.18em] text-text">WARDEN</p>
        <p class="mt-0.5 truncate text-[10px] text-muted">{{ t('brand.tagline') }}</p>
      </div>
    </div>

    <nav class="mt-8 flex-1 space-y-6 overflow-y-auto scroll-thin">
      <section v-for="group in navGroups" :key="group.label">
        <p class="px-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">
          {{ t(group.label) }}
        </p>
        <div class="mt-2 space-y-1">
          <RouterLink
            v-for="item in group.items"
            :key="item.to"
            :to="item.to"
            class="nav-link group"
            active-class="active"
          >
            <component :is="item.icon" class="h-[16px] w-[16px] shrink-0" :stroke-width="1.7" />
            <span class="truncate">{{ t(item.label) }}</span>
            <span class="nav-dot ml-auto h-1.5 w-1.5 rounded-full bg-accent opacity-0 transition"></span>
          </RouterLink>
        </div>
      </section>
    </nav>

  </aside>
</template>
