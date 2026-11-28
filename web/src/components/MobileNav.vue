<script setup lang="ts">
import { lockBodyScroll, unlockBodyScroll } from '../lib/scroll-lock'
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { X } from '@lucide/vue'

import BrandMark from './BrandMark.vue'
import { useI18n } from '../lib/i18n'
import { navGroups } from '../lib/nav'

const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()
const closeButton = ref<HTMLButtonElement | null>(null)
const panel = ref<HTMLElement | null>(null)
let lastFocused: HTMLElement | null = null
let scrollLocked = false

function onKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    emit('close')
    return
  }
  if (event.key !== 'Tab' || !panel.value) return

  const focusable = Array.from(
    panel.value.querySelectorAll<HTMLElement>('a[href], button:not([disabled])'),
  )
  if (!focusable.length) return

  const first = focusable[0]
  const last = focusable[focusable.length - 1]
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first.focus()
  }
}

watch(
  () => props.open,
  (open) => {
    if (open) {
      if (!scrollLocked) {
        lockBodyScroll()
        scrollLocked = true
      }
    } else if (scrollLocked) {
      unlockBodyScroll()
      scrollLocked = false
    }
    if (open) {
      lastFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
      window.addEventListener('keydown', onKeydown)
      nextTick(() => closeButton.value?.focus())
    } else {
      window.removeEventListener('keydown', onKeydown)
      lastFocused?.focus()
      lastFocused = null
    }
  },
)

onBeforeUnmount(() => {
  if (scrollLocked) {
    unlockBodyScroll()
    scrollLocked = false
  }
  window.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="drawer">
      <div v-if="open" class="fixed inset-0 z-50 lg:hidden">
        <div class="drawer-backdrop absolute inset-0" @click="emit('close')"></div>

        <aside
          ref="panel"
          class="drawer-panel absolute inset-y-0 left-0 flex w-[84%] max-w-[320px] flex-col border-r border-line bg-surface pb-[env(safe-area-inset-bottom)] shadow-2xl"
          role="dialog"
          aria-modal="true"
          :aria-label="t('nav.menu')"
        >
          <header class="flex h-[60px] shrink-0 items-center gap-3 border-b border-line px-4">
            <BrandMark size="sm" />
            <div class="min-w-0">
              <p class="text-[14px] font-semibold tracking-[0.18em] text-text">WARDEN</p>
              <p class="truncate text-[10px] text-muted">{{ t('brand.tagline') }}</p>
            </div>
            <button
              ref="closeButton"
              type="button"
              class="icon-btn ml-auto"
              :aria-label="t('nav.close')"
              @click="emit('close')"
            >
              <X class="h-4 w-4" :stroke-width="1.8" />
            </button>
          </header>

          <nav class="flex-1 space-y-6 overflow-y-auto scroll-thin px-4 py-5">
            <section v-for="group in navGroups" :key="group.label">
              <p class="px-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">
                {{ t(group.label) }}
              </p>
              <div class="mt-2 space-y-1">
                <RouterLink
                  v-for="item in group.items"
                  :key="item.to"
                  :to="item.to"
                  class="nav-link"
                  active-class="active"
                  @click="emit('close')"
                >
                  <component :is="item.icon" class="h-[16px] w-[16px] shrink-0" :stroke-width="1.7" />
                  <span class="truncate">{{ t(item.label) }}</span>
                  <span class="nav-dot ml-auto h-1.5 w-1.5 rounded-full bg-accent opacity-0 transition"></span>
                </RouterLink>
              </div>
            </section>
          </nav>
        </aside>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.drawer-backdrop {
  background: rgba(15, 23, 42, 0.42);
  backdrop-filter: blur(2px);
}

.drawer-enter-active,
.drawer-leave-active {
  transition: opacity 220ms ease;
}

.drawer-enter-active .drawer-panel,
.drawer-leave-active .drawer-panel {
  transition: transform 280ms cubic-bezier(0.22, 1, 0.36, 1);
}

.drawer-enter-from,
.drawer-leave-to {
  opacity: 0;
}

.drawer-enter-from .drawer-panel,
.drawer-leave-to .drawer-panel {
  transform: translateX(-102%);
}

@media (prefers-reduced-motion: reduce) {
  .drawer-enter-active,
  .drawer-leave-active,
  .drawer-enter-active .drawer-panel,
  .drawer-leave-active .drawer-panel {
    transition: none;
  }
}
</style>
