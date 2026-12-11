<script setup lang="ts">
import { CircleAlert, FileDown, Globe, Loader2, Network, Radar, ShieldCheck } from 'lucide-vue-next'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { errorMessage } from '@/api/client'
import { scanApi } from '@/api/endpoints'
import { type Scan, SEVERITIES } from '@/api/types'
import ArticleBars from '@/components/ArticleBars.vue'
import FindingsTable from '@/components/FindingsTable.vue'
import ScanHistoryChart from '@/components/ScanHistoryChart.vue'
import ScanLauncher from '@/components/ScanLauncher.vue'
import ScoreGauge from '@/components/ScoreGauge.vue'
import SeveritySwatch from '@/components/SeveritySwatch.vue'
import StatTile from '@/components/StatTile.vue'
import { ENTITY_LABELS, formatDate, SEVERITY_LABELS, STATUS_LABELS } from '@/composables/format'
import { useAuthStore } from '@/stores/auth'
import { useOrgStore } from '@/stores/org'
import { useScanStore } from '@/stores/scans'

const auth = useAuthStore()
const org = useOrgStore()
const scans = useScanStore()
const router = useRouter()

const recent = ref<Scan[]>([])
const lastFailure = ref<Scan | null>(null)
const articleFilter = ref<string | null>(null)
const downloading = ref(false)
const error = ref<string | null>(null)
const historyView = ref<'chart' | 'table'>('chart')

const dash = computed(() => org.dashboard)
const latest = computed(() => dash.value?.latest_scan ?? null)

async function refresh(): Promise<void> {
  const id = org.selectedId
  if (!id) return
  error.value = null
  try {
    await org.loadDashboard()
    recent.value = await scanApi.list(id, 10)
  } catch (err) {
    error.value = errorMessage(err, 'Impossibile caricare la dashboard')
  }
}

function onScanFinished(scan: Scan): void {
  lastFailure.value = scan.status === 'failed' ? scan : null
  void refresh()
}

watch(
  () => org.selectedId,
  (id) => {
    lastFailure.value = null
    articleFilter.value = null
    scans.stop()
    if (!id) return
    void refresh()
    void scans.resume(id, onScanFinished)
  },
  { immediate: true },
)
onBeforeUnmount(() => scans.stop())

async function downloadPdf(): Promise<void> {
  if (!latest.value) return
  downloading.value = true
  try {
    await scanApi.downloadReport(latest.value.id)
  } catch (err) {
    error.value = errorMessage(err, 'Download del report non riuscito')
  } finally {
    downloading.value = false
  }
}

function filterArticle(article: string): void {
  articleFilter.value = article
  document.getElementById('findings')?.scrollIntoView({ behavior: 'smooth' })
}
</script>

<template>
  <div v-if="!org.selected" class="py-20 text-center text-slate-500">
    <Loader2 v-if="!org.organizations.length" class="mx-auto h-6 w-6 animate-spin" />
  </div>
  <div v-else class="space-y-6">
    <!-- Header -->
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div>
        <h1 class="text-2xl font-semibold text-slate-900">{{ org.selected.name }}</h1>
        <p class="mt-1 text-sm text-slate-500">
          {{ ENTITY_LABELS[org.selected.nis2_entity_type] }}
          <template v-if="org.selected.sector"> · {{ org.selected.sector }}</template>
          <template v-if="latest"> · ultima scansione {{ formatDate(latest.finished_at) }}</template>
        </p>
      </div>
      <div class="flex flex-col items-stretch gap-2 sm:items-end">
        <ScanLauncher v-if="auth.canScan" :org-id="org.selected.id" :domains="org.domains" @finished="onScanFinished" />
        <button
          v-if="latest"
          type="button"
          class="inline-flex items-center justify-center gap-2 rounded-md bg-white px-4 py-2 text-sm font-medium text-slate-700 ring-1 ring-slate-300 hover:bg-slate-50 disabled:opacity-60"
          :disabled="downloading"
          @click="downloadPdf"
        >
          <Loader2 v-if="downloading" class="h-4 w-4 animate-spin" /><FileDown v-else class="h-4 w-4" />
          Scarica report PDF
        </button>
      </div>
    </div>

    <p v-if="error" class="rounded-md bg-red-50 px-4 py-3 text-sm text-red-800" role="alert">{{ error }}</p>
    <div v-if="lastFailure" class="flex items-start gap-2 rounded-md bg-red-50 px-4 py-3 text-sm text-red-800" role="alert">
      <CircleAlert class="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span>Scansione di {{ lastFailure.hostname }} non riuscita: {{ lastFailure.error }}</span>
    </div>

    <div v-if="org.loading && !dash" class="py-20 text-center"><Loader2 class="mx-auto h-6 w-6 animate-spin text-slate-400" /></div>

    <template v-else-if="dash">
      <!-- Score + KPIs -->
      <div class="grid gap-6 lg:grid-cols-3">
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
          <h2 class="text-sm font-semibold text-slate-900">NIS2 Readiness Score</h2>
          <p class="text-xs text-slate-500">Postura esterna rispetto all'art. 21 NIS2</p>
          <div class="mt-4"><ScoreGauge :score="latest?.score ?? null" /></div>
        </section>
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200 lg:col-span-2">
          <h2 class="text-sm font-semibold text-slate-900">Rilievi dell'ultima scansione</h2>
          <ul class="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
            <li v-for="s in SEVERITIES" :key="s" class="rounded-lg bg-slate-50 p-3">
              <div class="flex items-center gap-1.5 text-xs font-medium text-slate-600">
                <SeveritySwatch :severity="s" /> {{ SEVERITY_LABELS[s] }}
              </div>
              <p class="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{{ latest?.severity_counts[s] ?? 0 }}</p>
            </li>
          </ul>
          <div class="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3">
            <StatTile label="Domini" :icon="Globe" :value="dash.domains_total" :hint="`${dash.domains_verified} verificati`" />
            <StatTile label="Sottodomini rilevati" :icon="Network" :value="dash.subdomains_discovered" hint="Certificate Transparency" />
            <StatTile label="Porte critiche aperte" :icon="Radar" :value="dash.open_ports" hint="Solo domini verificati" />
          </div>
        </section>
      </div>

      <!-- History + articles -->
      <div class="grid gap-6 lg:grid-cols-5">
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200 lg:col-span-3">
          <div class="flex items-center justify-between">
            <h2 class="text-sm font-semibold text-slate-900">Andamento dello score</h2>
            <div class="inline-flex rounded-md text-xs ring-1 ring-slate-300" role="group" aria-label="Vista storico">
              <button v-for="v in (['chart', 'table'] as const)" :key="v" type="button"
                class="px-2.5 py-1 first:rounded-l-md last:rounded-r-md"
                :class="historyView === v ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-50'"
                :aria-pressed="historyView === v" @click="historyView = v">
                {{ v === 'chart' ? 'Grafico' : 'Tabella' }}
              </button>
            </div>
          </div>
          <div class="mt-4">
            <template v-if="historyView === 'chart'">
              <ScanHistoryChart v-if="dash.history.length" :history="dash.history" @select="(id) => router.push(`/scans/${id}`)" />
              <p v-else class="py-16 text-center text-sm text-slate-500">Nessuna scansione completata.</p>
            </template>
            <div v-else class="max-h-56 overflow-y-auto">
              <table class="min-w-full text-sm">
                <thead class="sticky top-0 bg-white text-left text-xs uppercase tracking-wide text-slate-500">
                  <tr><th class="py-1.5">Data</th><th>Dominio</th><th>Stato</th><th class="text-right">Score</th></tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  <tr v-for="s in recent" :key="s.id" class="cursor-pointer hover:bg-slate-50" @click="router.push(`/scans/${s.id}`)">
                    <td class="py-1.5 text-slate-700">{{ formatDate(s.finished_at ?? s.created_at) }}</td>
                    <td class="font-mono text-xs text-slate-600">{{ s.hostname }}</td>
                    <td class="text-slate-600">{{ STATUS_LABELS[s.status] }}</td>
                    <td class="text-right font-semibold tabular-nums">{{ s.score ?? '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>
        <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200 lg:col-span-2">
          <h2 class="text-sm font-semibold text-slate-900">Rilievi per articolo NIS2</h2>
          <p class="mb-4 text-xs text-slate-500">Esclusi i rilievi informativi · clic per filtrare</p>
          <ArticleBars :counts="dash.findings_by_article" @select="filterArticle" />
        </section>
      </div>

      <!-- Findings -->
      <section id="findings" class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
        <div class="mb-4 flex items-center gap-2">
          <ShieldCheck class="h-5 w-5 text-indigo-600" aria-hidden="true" />
          <h2 class="text-sm font-semibold text-slate-900">Rilievi e rimedi</h2>
          <span v-if="latest" class="text-xs text-slate-500">· {{ latest.hostname }}</span>
        </div>
        <FindingsTable v-if="latest" :scan-id="latest.id" :initial-article="articleFilter" />
        <p v-else class="py-8 text-center text-sm text-slate-500">
          {{ auth.canScan ? 'Avvia la prima scansione per vedere i rilievi.' : 'Nessuna scansione disponibile.' }}
        </p>
      </section>
    </template>
  </div>
</template>
