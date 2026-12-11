<script setup lang="ts">
import { BadgeCheck, Check, Copy, Globe, Loader2, Plus, RefreshCw, ShieldQuestion } from 'lucide-vue-next'
import { reactive, ref, watch } from 'vue'
import { errorMessage } from '@/api/client'
import { orgApi } from '@/api/endpoints'
import type { Domain, EntityType } from '@/api/types'
import { ENTITY_LABELS, formatDate } from '@/composables/format'
import { useAuthStore } from '@/stores/auth'
import { useOrgStore } from '@/stores/org'

const auth = useAuthStore()
const org = useOrgStore()

const newOrg = reactive({ name: '', vat_number: '', sector: '', nis2_entity_type: 'important' as EntityType })
const creatingOrg = ref(false)
const orgError = ref<string | null>(null)

const hostname = ref('')
const addingDomain = ref(false)
const domainError = ref<string | null>(null)
const verifying = ref<string | null>(null)
const verifyMsg = ref<Record<string, string>>({})
const copied = ref<string | null>(null)

watch(() => org.selectedId, () => { domainError.value = null; verifyMsg.value = {}; void org.loadDomains() }, { immediate: true })

async function createOrg(): Promise<void> {
  creatingOrg.value = true
  orgError.value = null
  try {
    const created = await orgApi.create({
      name: newOrg.name,
      vat_number: newOrg.vat_number || null,
      sector: newOrg.sector || null,
      nis2_entity_type: newOrg.nis2_entity_type,
    })
    Object.assign(newOrg, { name: '', vat_number: '', sector: '', nis2_entity_type: 'important' })
    await org.loadOrganizations()
    org.select(created.id)
  } catch (err) {
    orgError.value = errorMessage(err, 'Creazione non riuscita')
  } finally {
    creatingOrg.value = false
  }
}

async function addDomain(): Promise<void> {
  if (!org.selectedId) return
  addingDomain.value = true
  domainError.value = null
  try {
    await orgApi.addDomain(org.selectedId, hostname.value)
    hostname.value = ''
    await org.loadDomains()
  } catch (err) {
    domainError.value = errorMessage(err, 'Dominio non valido')
  } finally {
    addingDomain.value = false
  }
}

async function verify(d: Domain): Promise<void> {
  verifying.value = d.id
  try {
    const res = await orgApi.verifyDomain(d.id)
    verifyMsg.value = {
      ...verifyMsg.value,
      [d.id]: res.verified ? 'Dominio verificato.' : 'Record TXT non ancora trovato: la propagazione DNS può richiedere alcuni minuti.',
    }
    await org.loadDomains()
  } catch (err) {
    verifyMsg.value = { ...verifyMsg.value, [d.id]: errorMessage(err) }
  } finally {
    verifying.value = null
  }
}

async function copy(d: Domain): Promise<void> {
  await navigator.clipboard.writeText(d.verification_record)
  copied.value = d.id
  setTimeout(() => (copied.value = null), 1500)
}
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold text-slate-900">Organizzazioni e domini</h1>

    <div class="grid gap-6 lg:grid-cols-3">
      <!-- Organizations -->
      <section class="space-y-4">
        <ul class="space-y-2">
          <li v-for="o in org.organizations" :key="o.id">
            <button type="button" class="w-full rounded-lg p-4 text-left ring-1 transition"
              :class="o.id === org.selectedId ? 'bg-indigo-50 ring-indigo-300' : 'bg-white ring-slate-200 hover:ring-slate-300'"
              @click="org.select(o.id)">
              <p class="font-medium text-slate-900">{{ o.name }}</p>
              <p class="text-xs text-slate-500">{{ ENTITY_LABELS[o.nis2_entity_type] }}<template v-if="o.sector"> · {{ o.sector }}</template></p>
            </button>
          </li>
        </ul>

        <form v-if="auth.isAdmin" class="space-y-3 rounded-lg bg-white p-4 ring-1 ring-slate-200" @submit.prevent="createOrg">
          <h2 class="text-sm font-semibold text-slate-900">Nuova organizzazione</h2>
          <input v-model="newOrg.name" required minlength="2" placeholder="Ragione sociale"
            class="w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
          <div class="grid grid-cols-2 gap-2">
            <input v-model="newOrg.vat_number" placeholder="Partita IVA"
              class="rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
            <input v-model="newOrg.sector" placeholder="Settore"
              class="rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
          </div>
          <select v-model="newOrg.nis2_entity_type" class="w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300">
            <option v-for="(label, key) in ENTITY_LABELS" :key="key" :value="key">{{ label }}</option>
          </select>
          <p v-if="orgError" class="text-sm text-red-700">{{ orgError }}</p>
          <button type="submit" :disabled="creatingOrg"
            class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-3 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-60">
            <Loader2 v-if="creatingOrg" class="h-4 w-4 animate-spin" /><Plus v-else class="h-4 w-4" /> Crea
          </button>
        </form>
      </section>

      <!-- Domains -->
      <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200 lg:col-span-2">
        <h2 class="text-sm font-semibold text-slate-900">Domini di {{ org.selected?.name }}</h2>
        <p class="mt-1 text-xs text-slate-500">
          I controlli passivi (email, TLS, header, Certificate Transparency) girano su ogni dominio.
          Il controllo delle porte esposte richiede la verifica della proprietà tramite record DNS TXT.
        </p>

        <form class="mt-4 flex gap-2" @submit.prevent="addDomain">
          <label class="relative flex-1">
            <Globe class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <span class="sr-only">Nuovo dominio</span>
            <input v-model="hostname" required placeholder="azienda-esempio.it"
              class="w-full rounded-md py-2 pl-8 pr-3 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
          </label>
          <button type="submit" :disabled="addingDomain"
            class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-3 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-60">
            <Loader2 v-if="addingDomain" class="h-4 w-4 animate-spin" /><Plus v-else class="h-4 w-4" /> Aggiungi
          </button>
        </form>
        <p v-if="domainError" class="mt-2 text-sm text-red-700">{{ domainError }}</p>

        <ul class="mt-6 divide-y divide-slate-100">
          <li v-for="d in org.domains" :key="d.id" class="py-4">
            <div class="flex flex-wrap items-center gap-3">
              <span class="font-mono text-sm font-medium text-slate-900">{{ d.hostname }}</span>
              <span v-if="d.verified" class="inline-flex items-center gap-1 rounded-md bg-green-50 px-2 py-0.5 text-xs font-medium text-green-800 ring-1 ring-inset ring-green-200">
                <BadgeCheck class="h-3.5 w-3.5" aria-hidden="true" /> Verificato {{ formatDate(d.verified_at) }}
              </span>
              <span v-else class="inline-flex items-center gap-1 rounded-md bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800 ring-1 ring-inset ring-amber-200">
                <ShieldQuestion class="h-3.5 w-3.5" aria-hidden="true" /> Non verificato
              </span>
            </div>
            <div v-if="!d.verified" class="mt-3 rounded-md bg-slate-50 p-3 text-sm">
              <p class="text-slate-600">Pubblica questo record TXT su <span class="font-mono">{{ d.hostname }}</span>:</p>
              <div class="mt-2 flex items-center gap-2">
                <code class="flex-1 overflow-x-auto rounded bg-white px-2 py-1 font-mono text-xs ring-1 ring-slate-200">{{ d.verification_record }}</code>
                <button type="button" class="rounded p-1.5 text-slate-500 hover:bg-white hover:text-slate-900" :aria-label="`Copia record per ${d.hostname}`" @click="copy(d)">
                  <Check v-if="copied === d.id" class="h-4 w-4 text-green-700" /><Copy v-else class="h-4 w-4" />
                </button>
                <button type="button" :disabled="verifying === d.id"
                  class="inline-flex items-center gap-1.5 rounded-md bg-white px-3 py-1.5 text-xs font-medium ring-1 ring-slate-300 hover:bg-slate-50 disabled:opacity-60"
                  @click="verify(d)">
                  <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': verifying === d.id }" /> Verifica
                </button>
              </div>
              <p v-if="verifyMsg[d.id]" class="mt-2 text-xs text-slate-600" role="status">{{ verifyMsg[d.id] }}</p>
            </div>
          </li>
          <li v-if="!org.domains.length" class="py-8 text-center text-sm text-slate-500">Nessun dominio registrato.</li>
        </ul>
      </section>
    </div>
  </div>
</template>
