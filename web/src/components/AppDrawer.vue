<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { lockBodyScroll, unlockBodyScroll } from '../lib/scroll-lock'

const props = defineProps<{
  open: boolean
  title: string
  subtitle?: string
  error?: string
}>()

const emit = defineEmits<{ close: [] }>()
const panel = ref<HTMLElement | null>(null)
let previousFocus: HTMLElement | null = null
let scrollLocked = false

function focusable(): HTMLElement[] {
  if (!panel.value) return []
  return Array.from(
    panel.value.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((element) => element.offsetParent !== null)
}

function onKey(event: KeyboardEvent) {
  if (!props.open) return
  if (event.key === 'Escape') {
    emit('close')
    return
  }
  if (event.key !== 'Tab') return
  const items = focusable()
  if (!items.length) return
  const first = items[0]
  const last = items[items.length - 1]
  if (
    event.shiftKey &&
    (document.activeElement === first || document.activeElement === panel.value)
  ) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first.focus()
  }
}

watch(
  () => props.open,
  async (open) => {
    if (open) {
      previousFocus = document.activeElement as HTMLElement | null
      if (!scrollLocked) {
        lockBodyScroll()
        scrollLocked = true
      }
      await nextTick()
      const items = focusable()
      ;(items[0] ?? panel.value)?.focus()
    } else {
      if (scrollLocked) {
        unlockBodyScroll()
        scrollLocked = false
      }
      previousFocus?.focus()
      previousFocus = null
    }
  },
)

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKey)
  if (scrollLocked) {
    unlockBodyScroll()
    scrollLocked = false
  }
})
</script>

<template>
  <Teleport to="body">
    <Transition name="drawer">
      <div v-if="open" class="fixed inset-0 z-50 flex justify-end">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="emit('close')"></div>
        <section
          ref="panel"
          class="drawer-panel relative flex h-full w-full flex-col overflow-hidden border-l border-line bg-surface shadow-lift sm:max-w-[min(96vw,1000px)]"
          role="dialog"
          aria-modal="true"
          tabindex="-1"
        >
          <header class="flex items-start gap-3 border-b border-line px-4 py-3 sm:px-5 sm:py-4">
            <div class="min-w-0 flex-1">
              <h2 class="text-[16px] font-semibold text-text">{{ title }}</h2>
              <p v-if="subtitle" class="mt-1 truncate font-mono text-[11px] leading-5 text-muted">{{ subtitle }}</p>
            </div>
            <div class="flex shrink-0 items-center gap-1.5">
              <slot name="actions" />
            </div>
          </header>
          <p v-if="error" class="error-banner mx-4 mt-3 sm:mx-5">{{ error }}</p>
          <div class="scroll-thin min-h-0 flex-1 overflow-y-auto px-4 py-4 sm:px-5">
            <slot />
          </div>
        </section>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.drawer-enter-active .drawer-panel,
.drawer-leave-active .drawer-panel {
  transition: transform 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.drawer-enter-from .drawer-panel,
.drawer-leave-to .drawer-panel {
  transform: translateX(18px);
}
.drawer-panel {
  padding-bottom: env(safe-area-inset-bottom);
}
</style>
