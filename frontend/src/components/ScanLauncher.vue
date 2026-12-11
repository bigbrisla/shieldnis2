<script setup lang="ts">
import { Loader2, Play } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import { errorMessage } from '@/api/client'
import type { Domain, Scan } from '@/api/types'
import { STATUS_LABELS } from '@/composables/format'
import { useScanStore } from '@/stores/scans'

const props = defineProps<{ orgId: string; domains: Domain[] }>()
const emit = defineEmits<{ finished: [scan: Scan] }>()

const scans = useScanStore()
const domainId = ref<string>('')
const error = ref<string | null>(null)
const starting = ref(false)

watch(
  () => props.domains,
  (doms) => {
    if (!doms.some((d) => d.id === domainId.value)) domainId.value = doms[0]?.id ?? ''
  },
  { immediate: true },
)

const running = computed(() => scans.active && (scans.active.status === 'queued' || scans.active.status === 'running'))

async function start(): Promise<void> {
  if (!domainId.value) return
  error.value = null
  starting.value = true
  try {
    await scans.start(props.orgId, domainId.value, (scan) => emit('finished', scan))
  } catch (err) {
    error.value = errorMessage(err, 'Impossibile avviare la scansione')
  } finally {
    starting.value = false
  }
}
</script>

<template>
  <div class="flex flex-col items-stretch gap-2 sm:items-end">
    <div class="flex flex-wrap items-center gap-2">
      <select
        v-if="domains.length > 1"
        v-model="domainId"
        :disabled="!!running"
        class="rounded-md bg-white py-2 pl-3 pr-8 text-sm ring-1 ring-slate-300 focus:ring-2 focus:ring-indigo-500"
        aria-label="Dominio da scansionare"
      >
        <option v-for="d in domains" :key="d.id" :value="d.id">{{ d.hostname }}</option>
      </select>
      <button
        type="button"
        class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        :disabled="!domainId || starting || !!running"
        @click="start"
      >
        <Loader2 v-if="starting || running" class="h-4 w-4 animate-spin" />
        <Play v-else class="h-4 w-4" />
        {{ running ? 'Scansione in corso…' : 'Avvia nuova scansione' }}
      </button>
    </div>
    <div v-if="running && scans.active" class="w-full sm:w-72" role="status" aria-live="polite">
      <div class="flex justify-between text-xs text-slate-600">
        <span>{{ STATUS_LABELS[scans.active.status] }} · {{ scans.active.hostname }}</span>
        <span class="tabular-nums">{{ scans.active.progress }}%</span>
      </div>
      <div class="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-200">
        <div class="h-full rounded-full bg-indigo-600 transition-[width] duration-500" :style="{ width: `${Math.max(5, scans.active.progress)}%` }" />
      </div>
    </div>
    <p v-if="!domains.length" class="text-xs text-slate-500">Aggiungi un dominio per avviare una scansione.</p>
    <p v-if="error" class="text-sm text-red-700">{{ error }}</p>
  </div>
</template>
