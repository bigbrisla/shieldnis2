<script setup lang="ts">
import { KeyRound, Loader2, ShieldCheck } from 'lucide-vue-next'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { errorMessage } from '@/api/client'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const router = useRouter()
const route = useRoute()

const email = ref('')
const password = ref('')
const otp = ref('')
const needOtp = ref(false)
const loading = ref(false)
const error = ref<string | null>(route.query.expired ? 'Sessione scaduta, effettua di nuovo l’accesso.' : null)

async function submit(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    await auth.login(email.value, password.value, needOtp.value ? otp.value : undefined)
    const redirect = typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/') ? route.query.redirect : '/'
    await router.replace(redirect)
  } catch (err) {
    const msg = errorMessage(err, 'Accesso non riuscito')
    if (msg === 'otp_required') {
      needOtp.value = true
      error.value = null
    } else {
      error.value = msg
    }
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-gradient-to-br from-slate-900 via-slate-800 to-indigo-950 p-4">
    <div class="w-full max-w-sm">
      <div class="mb-8 flex flex-col items-center text-white">
        <ShieldCheck class="h-12 w-12 text-indigo-400" aria-hidden="true" />
        <h1 class="mt-3 text-2xl font-semibold">ShieldNIS2</h1>
        <p class="mt-1 text-sm text-slate-300">Valutazione del rischio esterno e readiness NIS2</p>
      </div>
      <form class="space-y-4 rounded-xl bg-white p-6 shadow-xl" @submit.prevent="submit">
        <div>
          <label for="email" class="block text-sm font-medium text-slate-700">Email</label>
          <input id="email" v-model="email" type="email" autocomplete="username" required
            class="mt-1 w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
        </div>
        <div>
          <label for="password" class="block text-sm font-medium text-slate-700">Password</label>
          <input id="password" v-model="password" type="password" autocomplete="current-password" required
            class="mt-1 w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
        </div>
        <div v-if="needOtp">
          <label for="otp" class="flex items-center gap-1.5 text-sm font-medium text-slate-700">
            <KeyRound class="h-4 w-4" aria-hidden="true" /> Codice di verifica (2FA)
          </label>
          <input id="otp" v-model="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus
            class="mt-1 w-full rounded-md px-3 py-2 text-center font-mono text-lg tracking-widest ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500" />
        </div>
        <p v-if="error" class="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800" role="alert">{{ error }}</p>
        <button type="submit" :disabled="loading"
          class="flex w-full items-center justify-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-60">
          <Loader2 v-if="loading" class="h-4 w-4 animate-spin" />
          Accedi
        </button>
      </form>
    </div>
  </div>
</template>
