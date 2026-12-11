<script setup lang="ts">
import { ChevronDown, ChevronRight, Search, X } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import { errorMessage } from '@/api/client'
import { scanApi } from '@/api/endpoints'
import { type Finding, type Severity, SEVERITIES } from '@/api/types'
import SeverityBadge from '@/components/SeverityBadge.vue'
import { SEVERITY_LABELS } from '@/composables/format'
import { NIS2_ARTICLES } from '@/composables/nis2'

const props = defineProps<{ scanId: string; initialArticle?: string | null }>()

const findings = ref<Finding[]>([])
const loading = ref(false)
const error = ref<string | null>(null)
const severity = ref<Severity[]>([])
const article = ref<string>(props.initialArticle ?? '')
const query = ref('')
const expanded = ref<Set<string>>(new Set())

let debounce: ReturnType<typeof setTimeout> | undefined
let requestSeq = 0

async function load(): Promise<void> {
  const seq = ++requestSeq
  loading.value = true
  error.value = null
  try {
    const result = await scanApi.findings(props.scanId, {
      severity: severity.value.length ? severity.value : undefined,
      article: article.value || undefined,
      q: query.value.trim() || undefined,
    })
    if (seq === requestSeq) findings.value = result
  } catch (err) {
    if (seq === requestSeq) error.value = errorMessage(err, 'Impossibile caricare i rilievi')
  } finally {
    if (seq === requestSeq) loading.value = false
  }
}

watch(() => props.scanId, () => { expanded.value = new Set(); void load() }, { immediate: true })
watch([severity, article], () => void load(), { deep: true })
watch(query, () => {
  clearTimeout(debounce)
  debounce = setTimeout(() => void load(), 300)
})
watch(() => props.initialArticle, (a) => { article.value = a ?? '' })

const hasFilters = computed(() => severity.value.length > 0 || !!article.value || !!query.value)

function toggleSeverity(s: Severity): void {
  severity.value = severity.value.includes(s) ? severity.value.filter((x) => x !== s) : [...severity.value, s]
}

function toggleRow(id: string): void {
  const next = new Set(expanded.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  expanded.value = next
}

function clearFilters(): void {
  severity.value = []
  article.value = ''
  query.value = ''
}

function evidenceEntries(f: Finding): [string, string][] {
  return Object.entries(f.evidence)
    .filter(([k]) => k !== 'demo')
    .map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)])
}
</script>

<template>
  <div>
    <!-- Filters: one row above the table -->
    <div class="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
      <div class="flex flex-wrap gap-1.5" role="group" aria-label="Filtra per severità">
        <button
          v-for="s in SEVERITIES"
          :key="s"
          type="button"
          class="rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset transition"
          :class="severity.includes(s)
            ? 'bg-slate-900 text-white ring-slate-900'
            : 'bg-white text-slate-700 ring-slate-300 hover:bg-slate-50'"
          :aria-pressed="severity.includes(s)"
          @click="toggleSeverity(s)"
        >
          {{ SEVERITY_LABELS[s] }}
        </button>
      </div>
      <select
        v-model="article"
        class="w-full max-w-[280px] truncate rounded-md bg-white py-1 pl-2 pr-8 text-sm ring-1 ring-slate-300 focus:ring-2 focus:ring-indigo-500 sm:w-auto"
        aria-label="Filtra per articolo NIS2"
      >
        <option value="">Tutti gli articoli</option>
        <option v-for="(title, code) in NIS2_ARTICLES" :key="code" :value="code">{{ code }} · {{ title }}</option>
      </select>
      <label class="relative ml-auto min-w-[200px] flex-1 sm:flex-none">
        <Search class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
        <input
          v-model="query"
          type="search"
          placeholder="Cerca titolo, asset, check…"
          class="w-full rounded-md bg-white py-1.5 pl-8 pr-3 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500"
        />
      </label>
      <button v-if="hasFilters" type="button" class="inline-flex items-center gap-1 text-sm text-slate-600 hover:text-slate-900" @click="clearFilters">
        <X class="h-4 w-4" /> Azzera
      </button>
    </div>

    <p v-if="error" class="py-6 text-sm text-red-700">{{ error }}</p>
    <div v-else class="overflow-x-auto" :class="{ 'opacity-60': loading }">
      <table class="min-w-full text-sm">
        <thead>
          <tr class="text-left text-xs uppercase tracking-wide text-slate-500">
            <th class="w-8 py-2" />
            <th class="py-2 pr-3 font-medium">Severità</th>
            <th class="py-2 pr-3 font-medium">Rilievo</th>
            <th class="hidden py-2 pr-3 font-medium md:table-cell">Articolo NIS2</th>
            <th class="hidden py-2 font-medium lg:table-cell">Asset</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <template v-for="f in findings" :key="f.id">
            <tr class="cursor-pointer align-top hover:bg-slate-50" @click="toggleRow(f.id)">
              <td class="py-3 pl-1 text-slate-400">
                <button type="button" :aria-expanded="expanded.has(f.id)" :aria-label="`Dettagli: ${f.title}`">
                  <component :is="expanded.has(f.id) ? ChevronDown : ChevronRight" class="h-4 w-4" />
                </button>
              </td>
              <td class="py-3 pr-3"><SeverityBadge :severity="f.severity" /></td>
              <td class="py-3 pr-3 font-medium text-slate-900">{{ f.title }}</td>
              <td class="hidden whitespace-nowrap py-3 pr-3 text-slate-600 md:table-cell" :title="f.nis2_article_title">{{ f.nis2_article }}</td>
              <td class="hidden max-w-[260px] truncate py-3 font-mono text-xs text-slate-500 lg:table-cell" :title="f.asset">{{ f.asset }}</td>
            </tr>
            <tr v-if="expanded.has(f.id)" class="bg-slate-50/70">
              <td />
              <td colspan="4" class="pb-5 pr-4 pt-1">
                <div class="grid gap-5 lg:grid-cols-2">
                  <div>
                    <h4 class="text-xs font-semibold uppercase tracking-wide text-slate-500">Impatto per l'azienda</h4>
                    <p class="mt-1 text-slate-700">{{ f.business_impact }}</p>
                    <p class="mt-3 text-xs text-slate-500">
                      {{ f.nis2_article }} – {{ f.nis2_article_title }} · <span class="font-mono">{{ f.check_id }}</span>
                    </p>
                    <dl v-if="evidenceEntries(f).length" class="mt-3 space-y-1 text-xs">
                      <div v-for="[k, v] in evidenceEntries(f)" :key="k" class="flex gap-2">
                        <dt class="shrink-0 font-medium text-slate-500">{{ k }}</dt>
                        <dd class="break-all font-mono text-slate-700">{{ v }}</dd>
                      </div>
                    </dl>
                  </div>
                  <div>
                    <h4 class="text-xs font-semibold uppercase tracking-wide text-slate-500">Come rimediare</h4>
                    <ol class="mt-1 list-decimal space-y-1 pl-5 text-slate-700">
                      <li v-for="(step, i) in f.remediation_steps" :key="i">{{ step }}</li>
                    </ol>
                  </div>
                </div>
              </td>
            </tr>
          </template>
          <tr v-if="!loading && findings.length === 0">
            <td colspan="5" class="py-10 text-center text-slate-500">
              {{ hasFilters ? 'Nessun rilievo corrisponde ai filtri.' : 'Nessun rilievo per questa scansione.' }}
            </td>
          </tr>
        </tbody>
      </table>
      <p class="pt-3 text-xs text-slate-500">{{ findings.length }} rilievi</p>
    </div>
  </div>
</template>
