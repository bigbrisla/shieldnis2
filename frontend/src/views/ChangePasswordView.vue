<script setup lang="ts">
import { KeyRound, LogOut } from 'lucide-vue-next'
import { useRouter } from 'vue-router'
import PasswordChangeForm from '@/components/PasswordChangeForm.vue'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()

async function done(): Promise<void> {
  await router.replace({ name: 'dashboard' })
}

async function logout(): Promise<void> {
  await auth.logout()
  await router.push({ name: 'login' })
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-gradient-to-br from-slate-900 via-slate-800 to-indigo-950 p-4">
    <div class="w-full max-w-md rounded-xl bg-white p-6 shadow-xl">
      <div class="mb-5 flex items-start gap-3">
        <KeyRound class="mt-0.5 h-6 w-6 shrink-0 text-indigo-600" aria-hidden="true" />
        <div>
          <h1 class="text-lg font-semibold text-slate-900">Scegli una nuova password</h1>
          <p class="mt-1 text-sm text-slate-600">
            Ciao {{ auth.user?.full_name }}, stai usando una password temporanea. Per continuare impostane una personale.
          </p>
        </div>
      </div>
      <PasswordChangeForm current-label="Password temporanea" submit-label="Salva e continua" @done="done" />
      <button type="button" class="mt-5 inline-flex items-center gap-1.5 text-sm text-slate-500 hover:text-slate-800" @click="logout">
        <LogOut class="h-4 w-4" /> Esci
      </button>
    </div>
  </div>
</template>
