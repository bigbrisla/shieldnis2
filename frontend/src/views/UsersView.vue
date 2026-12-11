<script setup lang="ts">
import { KeyRound, Loader2, Pencil, Search, ShieldCheck, ShieldOff, UserPlus, UserRoundCheck, UserRoundX } from 'lucide-vue-next'
import { computed, onMounted, reactive, ref } from 'vue'
import { errorMessage } from '@/api/client'
import { usersApi } from '@/api/endpoints'
import type { Role, User } from '@/api/types'
import BaseModal from '@/components/BaseModal.vue'
import TemporaryPasswordDialog from '@/components/TemporaryPasswordDialog.vue'
import { formatDate } from '@/composables/format'
import { ROLE_LABELS, useAuthStore } from '@/stores/auth'
import { useOrgStore } from '@/stores/org'

const auth = useAuthStore()
const org = useOrgStore()

const users = ref<User[]>([])
const loading = ref(true)
const error = ref<string | null>(null)
const query = ref('')
const roleFilter = ref<Role | ''>('')
const statusFilter = ref<'active' | 'inactive' | 'all'>('active')

// dialogs
const form = reactive({ open: false, editing: null as User | null, email: '', full_name: '', role: 'analyst' as Role, organization_id: '' })
const formError = ref<string | null>(null)
const saving = ref(false)
const tempPassword = ref<{ email: string; password: string; title: string } | null>(null)
const confirm = ref<{ title: string; text: string; action: () => Promise<void>; danger?: boolean } | null>(null)
const busy = ref(false)

const ROLES: Role[] = ['msp_admin', 'analyst', 'client_readonly']

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    users.value = await usersApi.list()
  } catch (err) {
    error.value = errorMessage(err, 'Impossibile caricare gli utenti')
  } finally {
    loading.value = false
  }
}
onMounted(load)

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  return users.value.filter((u) =>
    (!q || u.full_name.toLowerCase().includes(q) || u.email.includes(q)) &&
    (!roleFilter.value || u.role === roleFilter.value) &&
    (statusFilter.value === 'all' || (statusFilter.value === 'active') === u.is_active),
  )
})

function orgName(id: string | null): string {
  return org.organizations.find((o) => o.id === id)?.name ?? '—'
}

function replace(user: User): void {
  users.value = users.value.map((u) => (u.id === user.id ? user : u))
}

function openCreate(): void {
  Object.assign(form, { open: true, editing: null, email: '', full_name: '', role: 'analyst', organization_id: org.selectedId ?? '' })
  formError.value = null
}

function openEdit(u: User): void {
  Object.assign(form, { open: true, editing: u, email: u.email, full_name: u.full_name, role: u.role, organization_id: u.organization_id ?? org.selectedId ?? '' })
  formError.value = null
}

async function save(): Promise<void> {
  saving.value = true
  formError.value = null
  const organization_id = form.role === 'client_readonly' ? form.organization_id || null : null
  try {
    if (form.editing) {
      replace(await usersApi.update(form.editing.id, { full_name: form.full_name, role: form.role, organization_id }))
      form.open = false
    } else {
      const res = await usersApi.create({ email: form.email, full_name: form.full_name, role: form.role, organization_id })
      users.value = [...users.value, res.user]
      form.open = false
      tempPassword.value = { email: res.user.email, password: res.temporary_password, title: 'Utente creato' }
    }
  } catch (err) {
    formError.value = errorMessage(err, 'Salvataggio non riuscito')
  } finally {
    saving.value = false
  }
}

function ask(title: string, text: string, action: () => Promise<void>, danger = false): void {
  confirm.value = { title, text, action, danger }
}

async function runConfirm(): Promise<void> {
  if (!confirm.value) return
  busy.value = true
  try {
    await confirm.value.action()
    confirm.value = null
  } catch (err) {
    error.value = errorMessage(err)
    confirm.value = null
  } finally {
    busy.value = false
  }
}

const toggleActive = (u: User) =>
  ask(
    u.is_active ? 'Disattivare l\'utente?' : 'Riattivare l\'utente?',
    u.is_active
      ? `${u.full_name} verrà disconnesso subito e non potrà più accedere. Lo storico delle sue attività resta conservato.`
      : `${u.full_name} potrà di nuovo accedere con le sue credenziali.`,
    async () => replace(await usersApi.update(u.id, { is_active: !u.is_active })),
    u.is_active,
  )

const resetPassword = (u: User) =>
  ask('Reimpostare la password?', `Verrà generata una password temporanea per ${u.full_name}; le sessioni attive verranno chiuse.`, async () => {
    const res = await usersApi.resetPassword(u.id)
    replace(res.user)
    tempPassword.value = { email: res.user.email, password: res.temporary_password, title: 'Password reimpostata' }
  })

const reset2fa = (u: User) =>
  ask('Reimpostare la 2FA?', `La 2FA di ${u.full_name} verrà disattivata (es. telefono smarrito). Potrà riconfigurarla dal suo account.`, async () => {
    replace(await usersApi.reset2fa(u.id))
  }, true)

const inputCls = 'w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500'
const actionCls = 'rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-30'
</script>

<template>
  <div class="space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-semibold text-slate-900">Utenti</h1>
        <p class="mt-1 text-sm text-slate-500">Accessi del team MSP e dei referenti delle PMI clienti.</p>
      </div>
      <button type="button" class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500" @click="openCreate">
        <UserPlus class="h-4 w-4" /> Nuovo utente
      </button>
    </div>

    <p v-if="error" class="rounded-md bg-red-50 px-4 py-3 text-sm text-red-800" role="alert">{{ error }}</p>

    <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
      <div class="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        <label class="relative min-w-[220px] flex-1 sm:flex-none">
          <Search class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <span class="sr-only">Cerca utente</span>
          <input v-model="query" type="search" placeholder="Cerca nome o email…" class="w-full rounded-md py-1.5 pl-8 pr-3 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
        </label>
        <select v-model="roleFilter" class="rounded-md bg-white py-1.5 pl-2 pr-8 text-sm ring-1 ring-slate-300" aria-label="Filtra per ruolo">
          <option value="">Tutti i ruoli</option>
          <option v-for="r in ROLES" :key="r" :value="r">{{ ROLE_LABELS[r] }}</option>
        </select>
        <select v-model="statusFilter" class="rounded-md bg-white py-1.5 pl-2 pr-8 text-sm ring-1 ring-slate-300" aria-label="Filtra per stato">
          <option value="active">Attivi</option>
          <option value="inactive">Disattivati</option>
          <option value="all">Tutti</option>
        </select>
      </div>

      <div v-if="loading" class="py-12 text-center"><Loader2 class="mx-auto h-6 w-6 animate-spin text-slate-400" /></div>
      <div v-else class="overflow-x-auto">
        <table class="min-w-full text-sm">
          <thead>
            <tr class="text-left text-xs uppercase tracking-wide text-slate-500">
              <th class="py-2 pr-3 font-medium">Utente</th>
              <th class="py-2 pr-3 font-medium">Ruolo</th>
              <th class="hidden py-2 pr-3 font-medium md:table-cell">Sicurezza</th>
              <th class="hidden py-2 pr-3 font-medium lg:table-cell">Ultimo accesso</th>
              <th class="py-2 text-right font-medium">Azioni</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="u in filtered" :key="u.id" :class="{ 'opacity-60': !u.is_active }">
              <td class="py-3 pr-3">
                <p class="font-medium text-slate-900">
                  {{ u.full_name }}
                  <span v-if="u.id === auth.user?.id" class="text-xs font-normal text-slate-500">(tu)</span>
                </p>
                <p class="text-xs text-slate-500">{{ u.email }}</p>
              </td>
              <td class="py-3 pr-3">
                <p class="text-slate-800">{{ ROLE_LABELS[u.role] }}</p>
                <p v-if="u.organization_id" class="text-xs text-slate-500">{{ orgName(u.organization_id) }}</p>
              </td>
              <td class="hidden py-3 pr-3 md:table-cell">
                <div class="flex flex-wrap gap-1.5">
                  <span v-if="!u.is_active" class="rounded-md bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700 ring-1 ring-inset ring-slate-200">Disattivato</span>
                  <span v-if="u.must_change_password" class="inline-flex items-center gap-1 rounded-md bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800 ring-1 ring-inset ring-amber-200">
                    <KeyRound class="h-3 w-3" aria-hidden="true" /> Password temporanea
                  </span>
                  <span v-if="u.totp_enabled" class="inline-flex items-center gap-1 rounded-md bg-green-50 px-2 py-0.5 text-xs font-medium text-green-800 ring-1 ring-inset ring-green-200">
                    <ShieldCheck class="h-3 w-3" aria-hidden="true" /> 2FA
                  </span>
                  <span v-else class="inline-flex items-center gap-1 rounded-md bg-slate-50 px-2 py-0.5 text-xs text-slate-600 ring-1 ring-inset ring-slate-200">
                    <ShieldOff class="h-3 w-3" aria-hidden="true" /> No 2FA
                  </span>
                </div>
              </td>
              <td class="hidden py-3 pr-3 text-slate-600 lg:table-cell">{{ formatDate(u.last_login_at) }}</td>
              <td class="py-3 text-right">
                <div class="inline-flex gap-0.5">
                  <button type="button" :class="actionCls" title="Modifica" aria-label="Modifica" @click="openEdit(u)"><Pencil class="h-4 w-4" /></button>
                  <button type="button" :class="actionCls" title="Reimposta password" aria-label="Reimposta password" :disabled="u.id === auth.user?.id || !u.is_active" @click="resetPassword(u)"><KeyRound class="h-4 w-4" /></button>
                  <button type="button" :class="actionCls" title="Reimposta 2FA" aria-label="Reimposta 2FA" :disabled="!u.totp_enabled" @click="reset2fa(u)"><ShieldOff class="h-4 w-4" /></button>
                  <button type="button" :class="actionCls" :title="u.is_active ? 'Disattiva' : 'Riattiva'" :aria-label="u.is_active ? 'Disattiva' : 'Riattiva'" :disabled="u.id === auth.user?.id" @click="toggleActive(u)">
                    <UserRoundX v-if="u.is_active" class="h-4 w-4" /><UserRoundCheck v-else class="h-4 w-4" />
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!filtered.length">
              <td colspan="5" class="py-10 text-center text-slate-500">Nessun utente corrisponde ai filtri.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Create / edit -->
    <BaseModal v-if="form.open" :title="form.editing ? 'Modifica utente' : 'Nuovo utente'" @close="form.open = false">
      <form class="space-y-4 text-sm" @submit.prevent="save">
        <div>
          <label for="u-email" class="block font-medium text-slate-700">Email</label>
          <input id="u-email" v-model="form.email" type="email" required :disabled="!!form.editing" :class="[inputCls, 'mt-1 disabled:bg-slate-50 disabled:text-slate-500']" />
        </div>
        <div>
          <label for="u-name" class="block font-medium text-slate-700">Nome e cognome</label>
          <input id="u-name" v-model="form.full_name" required minlength="2" :class="[inputCls, 'mt-1']" />
        </div>
        <div>
          <label for="u-role" class="block font-medium text-slate-700">Ruolo</label>
          <select id="u-role" v-model="form.role" :disabled="form.editing?.id === auth.user?.id" :class="[inputCls, 'mt-1']">
            <option v-for="r in ROLES" :key="r" :value="r">{{ ROLE_LABELS[r] }}</option>
          </select>
          <p class="mt-1 text-xs text-slate-500">
            <template v-if="form.role === 'msp_admin'">Accesso completo a tutte le PMI, gestione organizzazioni e utenti.</template>
            <template v-else-if="form.role === 'analyst'">Tutte le PMI del partner: domini, scansioni e report.</template>
            <template v-else>Sola lettura su una singola PMI: dashboard, rilievi e report.</template>
          </p>
        </div>
        <div v-if="form.role === 'client_readonly'">
          <label for="u-org" class="block font-medium text-slate-700">Organizzazione</label>
          <select id="u-org" v-model="form.organization_id" required :class="[inputCls, 'mt-1']">
            <option v-for="o in org.organizations" :key="o.id" :value="o.id">{{ o.name }}</option>
          </select>
        </div>
        <p v-if="!form.editing" class="rounded-md bg-slate-50 px-3 py-2 text-xs text-slate-600">
          Verrà generata una password temporanea da comunicare all'utente, che dovrà cambiarla al primo accesso.
        </p>
        <p v-if="formError" class="rounded-md bg-red-50 px-3 py-2 text-red-800" role="alert">{{ formError }}</p>
        <div class="flex justify-end gap-2">
          <button type="button" class="rounded-md px-4 py-2 text-slate-600 hover:bg-slate-100" @click="form.open = false">Annulla</button>
          <button type="submit" :disabled="saving" class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-60">
            <Loader2 v-if="saving" class="h-4 w-4 animate-spin" /> {{ form.editing ? 'Salva' : 'Crea utente' }}
          </button>
        </div>
      </form>
    </BaseModal>

    <!-- Confirm -->
    <BaseModal v-if="confirm" :title="confirm.title" @close="confirm = null">
      <p class="text-sm text-slate-600">{{ confirm.text }}</p>
      <div class="mt-6 flex justify-end gap-2 text-sm">
        <button type="button" class="rounded-md px-4 py-2 text-slate-600 hover:bg-slate-100" @click="confirm = null">Annulla</button>
        <button type="button" :disabled="busy" class="inline-flex items-center gap-2 rounded-md px-4 py-2 font-semibold text-white disabled:opacity-60"
          :class="confirm.danger ? 'bg-red-600 hover:bg-red-500' : 'bg-indigo-600 hover:bg-indigo-500'" @click="runConfirm">
          <Loader2 v-if="busy" class="h-4 w-4 animate-spin" /> Conferma
        </button>
      </div>
    </BaseModal>

    <TemporaryPasswordDialog v-if="tempPassword" v-bind="tempPassword" @close="tempPassword = null" />
  </div>
</template>
