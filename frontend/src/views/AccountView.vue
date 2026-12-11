<script setup lang="ts">
import { ref } from 'vue'
import PasswordChangeForm from '@/components/PasswordChangeForm.vue'
import TwoFactorSettings from '@/components/TwoFactorSettings.vue'
import { formatDate } from '@/composables/format'
import { ROLE_LABELS, useAuthStore } from '@/stores/auth'
import { useOrgStore } from '@/stores/org'

const auth = useAuthStore()
const org = useOrgStore()
const pwMessage = ref<string | null>(null)

function orgName(id: string | null): string {
  return org.organizations.find((o) => o.id === id)?.name ?? '—'
}
</script>

<template>
  <div class="space-y-6">
    <h1 class="text-2xl font-semibold text-slate-900">Il mio account</h1>
    <div class="grid gap-6 lg:grid-cols-3">
      <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
        <h2 class="text-sm font-semibold text-slate-900">Profilo</h2>
        <dl v-if="auth.user" class="mt-4 space-y-3 text-sm">
          <div><dt class="text-xs text-slate-500">Nome</dt><dd class="font-medium text-slate-900">{{ auth.user.full_name }}</dd></div>
          <div><dt class="text-xs text-slate-500">Email</dt><dd class="text-slate-900">{{ auth.user.email }}</dd></div>
          <div><dt class="text-xs text-slate-500">Ruolo</dt><dd class="text-slate-900">{{ ROLE_LABELS[auth.user.role] }}</dd></div>
          <div v-if="auth.user.organization_id"><dt class="text-xs text-slate-500">Organizzazione</dt><dd class="text-slate-900">{{ orgName(auth.user.organization_id) }}</dd></div>
          <div><dt class="text-xs text-slate-500">Ultimo accesso</dt><dd class="text-slate-900">{{ formatDate(auth.user.last_login_at) }}</dd></div>
        </dl>
        <p class="mt-4 text-xs text-slate-500">Per modificare nome o ruolo rivolgiti a un amministratore.</p>
      </section>
      <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
        <h2 class="text-sm font-semibold text-slate-900">Password</h2>
        <p class="mb-4 mt-1 text-xs text-slate-500">Dopo il cambio, le altre sessioni attive vengono disconnesse.</p>
        <p v-if="pwMessage" class="mb-4 rounded-md bg-green-50 px-3 py-2 text-sm text-green-800" role="status">{{ pwMessage }}</p>
        <PasswordChangeForm @done="pwMessage = 'Password aggiornata.'" />
      </section>
      <section class="rounded-xl bg-white p-6 ring-1 ring-slate-200">
        <h2 class="mb-4 text-sm font-semibold text-slate-900">Autenticazione a due fattori</h2>
        <TwoFactorSettings />
      </section>
    </div>
  </div>
</template>
