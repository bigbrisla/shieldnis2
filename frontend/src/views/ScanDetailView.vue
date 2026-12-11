<script setup lang="ts">
import { ArrowLeft, FileDown, Loader2 } from 'lucide-vue-next'
import { ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { errorMessage } from '@/api/client'
import { scanApi } from '@/api/endpoints'
import { type Scan, SEVERITIES } from '@/api/types'
import FindingsTable from '@/components/FindingsTable.vue'
import ScoreGauge from '@/components/ScoreGauge.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import { formatDate, STATUS_LABELS } from '@/composables/format'

const props = defineProps<{ id: string }>()
const scan = ref<Scan | null>(null)
const error = ref<string | null>(null)
const downloading = ref(false)

watch(
  () => props.id,
  async (id) => {
    scan.value = null
    error.value = null
    try {
      scan.value = await scanApi.get(id)
    } catch (err) {
      error.value = errorMessage(err, 'Scansione non trovata')
    }
  },
  { immediate: true },
)

async function download(): Promise<void> {
  if (!scan.value) return
  downloading.value = true
  try {
    await scanApi.downloadReport(scan.value.id)
  } catch (err) {
    error.value = errorMessage(err, 'Download non riuscito')
  } finally {
    downloading.value = false
  }
}
</script>

<template>
  <div class="space-y-6">
    <RouterLink to="/" class="inline-flex items-center gap-1 text-sm text-slate-600 hover:text-slate-900">
      <ArrowLeft class="h-4 w-4" /> Dashboard
    </RouterLink>
    <p v-if="error" class="rounded-md bg-red-50 px-4 py-3 text-sm text-red-800" role="alert">{{ error }}</p>
    <div v-else-if="!scan" class="py-20 text-center"><Loader2 class="mx-auto h-6 w-6 animate-spin text-slate-400" /></div>
    <template v-else>
      <div class="grid gap-6 lg:grid-cols-3">
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200"><ScoreGauge :score="scan.score" /></section>
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200 lg:col-span-2">
          <div class="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h1 class="font-mono text-xl font-semibold text-slate-900">{{ scan.hostname }}</h1>
              <p class="mt-1 text-sm text-slate-500">
                {{ STATUS_LABELS[scan.status] }} · avviata {{ formatDate(scan.started_at ?? scan.created_at) }}
                · completata {{ formatDate(scan.finished_at) }}
              </p>
            </div>
            <button v-if="scan.status === 'completed'" type="button" :disabled="downloading"
              class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
              @click="download">
              <Loader2 v-if="downloading" class="h-4 w-4 animate-spin" /><FileDown v-else class="h-4 w-4" />
              Report PDF
            </button>
          </div>
          <p v-if="scan.error" class="mt-4 rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">{{ scan.error }}</p>
          <div class="mt-5 flex flex-wrap gap-2">
            <SeverityBadge v-for="s in SEVERITIES" :key="s" :severity="s" :count="scan.severity_counts[s] ?? 0" />
          </div>
        </section>
      </div>
      <section v-if="scan.status === 'completed'" class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
        <h2 class="mb-4 text-sm font-semibold text-slate-900">Rilievi e rimedi</h2>
        <FindingsTable :scan-id="scan.id" />
      </section>
    </template>
  </div>
</template>
