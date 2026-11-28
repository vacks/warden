<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { lockBodyScroll, unlockBodyScroll } from '../lib/scroll-lock'

const props = defineProps<{
  open: boolean
  title: string
  subtitle?: string
  wide?: boolean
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
  async (open) => {
    if (open) {
      previousFocus = document.activeElement as HTMLElement | null
      if (!scrollLocked) {
        lockBodyScroll()
        scrollLocked = true
      }
      await nextTick()
      focusable()[0]?.focus()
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

onMounted(() => {
  window.addEventListener('keydown', onKey)
})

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
    <Transition name="dialog">
      <div v-if="open" class="fixed inset-0 z-50 flex items-end justify-center sm:items-center sm:p-5">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="emit('close')"></div>
        <section
          ref="panel"
          class="dialog-panel relative flex max-h-[92vh] w-full flex-col overflow-hidden rounded-t-[24px] border border-line bg-surface shadow-lift sm:max-h-[88vh] sm:rounded-[24px]"
          :class="wide ? 'sm:max-w-[860px]' : 'sm:max-w-[560px]'"
          role="dialog"
          aria-modal="true"
          tabindex="-1"
        >
          <header class="flex items-start gap-2 border-b border-line px-4 py-3 sm:px-5 sm:py-4">
            <div class="min-w-0 flex-1">
              <h2 class="text-[16px] font-semibold text-text">{{ title }}</h2>
              <p v-if="subtitle" class="mt-1 text-[11px] leading-5 text-muted">{{ subtitle }}</p>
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
/* The backdrop must blur immediately when the dialog is inserted. Animating
 * the overlay opacity also animates backdrop-filter on many browsers, which
 * made the blur appear only after the panel had finished opening. */
.dialog-enter-active .dialog-panel,
.dialog-leave-active .dialog-panel {
  transition: transform 140ms cubic-bezier(0.22, 1, 0.36, 1);
}
.dialog-enter-from .dialog-panel,
.dialog-leave-to .dialog-panel {
  transform: translateY(8px) scale(0.992);
}

.dialog-panel {
  padding-bottom: env(safe-area-inset-bottom);
}
</style>
