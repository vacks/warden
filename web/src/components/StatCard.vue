<script setup lang="ts">
import { computed, type Component } from 'vue'
import { ArrowDownRight, ArrowUpRight } from '@lucide/vue'

const props = withDefaults(
  defineProps<{
    label: string
    value: string
    delta: string
    hint: string
    icon: Component
    tone?: 'blue' | 'teal' | 'violet' | 'orange' | 'neutral'
    spark?: number[]
  }>(),
  {
    tone: 'neutral',
    spark: () => [],
  },
)

const negative = computed(() => props.delta.trim().startsWith('-'))
const deltaIcon = computed(() => (negative.value ? ArrowDownRight : ArrowUpRight))
const deltaColor = computed(() => (negative.value ? 'var(--danger)' : 'var(--accent-strong)'))

const toneStyle = computed<Record<string, string>>(() => {
  switch (props.tone) {
    case 'teal':
      return {
        background: 'var(--teal-soft)',
        color: 'var(--teal)',
      }
    case 'violet':
      return {
        background: 'var(--violet-soft)',
        color: 'var(--violet)',
      }
    case 'orange':
      return {
        background: 'var(--warning-soft)',
        color: 'var(--warning)',
      }
    case 'blue':
      return {
        background: 'var(--accent-soft)',
        color: 'var(--accent-strong)',
      }
    default:
      return {
        background: 'var(--surface-2)',
        color: 'var(--muted)',
      }
  }
})

const maxSpark = computed(() => Math.max(...props.spark, 1))

function barHeight(value: number) {
  return `${Math.round(18 + (value / maxSpark.value) * 82)}%`
}
</script>

<template>
  <article class="card card-hover soft-enter p-4 sm:p-5">
    <div class="flex items-start justify-between gap-3">
      <span class="text-[10px] font-medium text-muted min-[360px]:text-[11px] sm:text-[12px]">{{ label }}</span>
      <span class="hidden h-7 w-7 items-center justify-center rounded-xl min-[380px]:flex sm:h-8 sm:w-8" :style="toneStyle">
        <component :is="icon" class="h-3.5 w-3.5 sm:h-4 sm:w-4" :stroke-width="1.8" />
      </span>
    </div>

    <div class="mt-4 flex items-end justify-between gap-4">
      <div class="min-w-0">
        <div class="stat-value whitespace-nowrap text-[24px] font-semibold leading-none text-text sm:text-[30px]">{{ value }}</div>
        <div class="mt-2 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[10px] sm:text-[11px]">
          <span class="inline-flex items-center gap-0.5 font-medium" :style="{ color: deltaColor }">
            <component :is="deltaIcon" class="h-3 w-3" :stroke-width="2" />
            {{ delta }}
          </span>
          <span class="text-muted">{{ hint }}</span>
        </div>
      </div>

      <div v-if="spark.length" class="hidden h-10 shrink-0 items-end gap-[3px] xl:flex">
        <span
          v-for="(value, index) in spark"
          :key="index"
          class="w-[3px] rounded-full"
          :style="{
            height: barHeight(value),
            background: 'color-mix(in srgb, var(--accent) 34%, transparent)',
          }"
        ></span>
      </div>
    </div>
  </article>
</template>
