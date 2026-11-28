<script setup lang="ts">
import { AlertCircle, CheckCircle2, Info, X } from '@lucide/vue'

import { toast } from '../lib/toast'

function icon(tone: string) {
  if (tone === 'success') return CheckCircle2
  if (tone === 'error') return AlertCircle
  return Info
}

function toneStyle(tone: string) {
  if (tone === 'success') {
    return { borderColor: 'color-mix(in srgb, var(--teal) 35%, var(--border))', color: 'var(--teal)' }
  }
  if (tone === 'error') {
    return { borderColor: 'color-mix(in srgb, var(--danger) 35%, var(--border))', color: 'var(--danger)' }
  }
  return { borderColor: 'var(--border)', color: 'var(--muted)' }
}
</script>

<template>
  <Teleport to="body">
    <div class="toast-host" aria-live="polite" aria-atomic="false">
      <TransitionGroup name="toast">
        <div v-for="item in toast.items" :key="item.id" class="toast-item" :style="toneStyle(item.tone)">
          <component :is="icon(item.tone)" class="mt-0.5 h-4 w-4 shrink-0" :stroke-width="1.9" />
          <p class="min-w-0 flex-1 text-[12px] leading-5 text-text">{{ item.message }}</p>
          <button type="button" class="shrink-0 text-muted hover:text-text" @click="toast.remove(item.id)">
            <X class="h-3.5 w-3.5" :stroke-width="1.9" />
          </button>
        </div>
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-host {
  position: fixed;
  right: 16px;
  bottom: calc(16px + env(safe-area-inset-bottom));
  z-index: 80;
  display: flex;
  width: min(380px, calc(100vw - 24px));
  flex-direction: column;
  gap: 8px;
  pointer-events: none;
}

.toast-item {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: color-mix(in srgb, var(--surface) 96%, transparent);
  padding: 10px 12px;
  box-shadow: 0 18px 50px -24px rgba(15, 23, 42, 0.5);
  backdrop-filter: blur(12px);
  pointer-events: auto;
}

@media (max-width: 640px) {
  .toast-host {
    right: 8px;
    left: 8px;
    width: auto;
  }
}

.toast-enter-active,
.toast-leave-active {
  transition: opacity 160ms ease, transform 180ms ease;
}
.toast-enter-from,
.toast-leave-to {
  opacity: 0;
  transform: translateY(8px);
}
</style>
