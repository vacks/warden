<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterView, useRoute } from 'vue-router'

import MobileNav from './MobileNav.vue'
import Sidebar from './Sidebar.vue'
import Topbar from './Topbar.vue'

const route = useRoute()
const mobileOpen = ref(false)
const fullHeight = computed(() => route.meta.fullHeight === true)

watch(
  () => route.fullPath,
  () => {
    mobileOpen.value = false
  },
)
</script>

<template>
  <div :class="fullHeight ? 'flex h-dvh overflow-hidden' : 'flex min-h-screen'">
    <Sidebar />
    <div class="flex min-w-0 flex-1 flex-col">
      <Topbar @open-menu="mobileOpen = true" />
      <main
        class="app-main px-3 pt-3 sm:px-6 sm:pt-5 lg:px-8"
        :class="fullHeight ? 'flex min-h-0 flex-1 flex-col overflow-hidden pb-0' : 'flex-1'"
      >
        <RouterView v-slot="{ Component }">
          <Transition name="page" mode="out-in">
            <component :is="Component" />
          </Transition>
        </RouterView>
      </main>
    </div>
    <MobileNav :open="mobileOpen" @close="mobileOpen = false" />
  </div>
</template>

<style scoped>
.app-main {
  padding-bottom: calc(3rem + env(safe-area-inset-bottom));
}

.page-enter-active,
.page-leave-active {
  transition: opacity 180ms ease, transform 180ms ease;
}

.page-enter-from,
.page-leave-to {
  opacity: 0;
  transform: translateY(4px);
}
</style>
