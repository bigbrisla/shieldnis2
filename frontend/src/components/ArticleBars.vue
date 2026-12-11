<script setup lang="ts">
import { computed } from 'vue'
import { NIS2_ARTICLES } from '@/composables/nis2'

const props = defineProps<{ counts: Record<string, number> }>()
const emit = defineEmits<{ select: [article: string] }>()

const rows = computed(() => {
  const entries = Object.entries(props.counts).sort((a, b) => b[1] - a[1])
  const max = Math.max(1, ...entries.map(([, n]) => n))
  return entries.map(([article, n]) => ({
    article,
    title: NIS2_ARTICLES[article] ?? article,
    n,
    pct: (n / max) * 100,
  }))
})
</script>

<template>
  <ul v-if="rows.length" class="space-y-3">
    <li v-for="row in rows" :key="row.article">
      <button
        type="button"
        class="group w-full text-left"
        :title="`Filtra i rilievi per ${row.article}`"
        @click="emit('select', row.article)"
      >
        <div class="mb-1 flex items-baseline justify-between gap-3 text-sm">
          <span class="truncate">
            <span class="font-medium text-slate-900">{{ row.article }}</span>
            <span class="text-slate-500"> · {{ row.title }}</span>
          </span>
          <span class="font-semibold tabular-nums text-slate-900">{{ row.n }}</span>
        </div>
        <div class="h-2 rounded-full bg-slate-100">
          <div
            class="h-2 rounded-full bg-series transition-[width] group-hover:brightness-110"
            :style="{ width: `${row.pct}%` }"
          />
        </div>
      </button>
    </li>
  </ul>
  <p v-else class="text-sm text-slate-500">Nessun rilievo da mappare.</p>
</template>
