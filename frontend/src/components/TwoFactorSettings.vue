<script setup lang="ts">
import { Loader2, ShieldCheck, ShieldOff } from 'lucide-vue-next'
import QRCode from 'qrcode'
import { ref } from 'vue'
import { errorMessage } from '@/api/client'
import { authApi } from '@/api/endpoints'
import { useAuthStore } from '@/stores/auth'

const auth = useAuthStore()
const step = ref<'idle' | 'enroll' | 'disable'>('idle')
const qr = ref<string | null>(null)
const secret = ref('')
const code = ref('')
const password = ref('')
const loading = ref(false)
const error = ref<string | null>(null)
const message = ref<string | null>(null)

function reset(): void {
  step.value = 'idle'
  qr.value = null
  secret.value = code.value = password.value = ''
  error.value = null
}

async function startEnroll(): Promise<void> {
  loading.value = true
  error.value = message.value = null
  try {
    const data = await authApi.totpEnroll()
    secret.value = data.secret
    // QR rendered locally: the TOTP secret never leaves the browser/backend.
    qr.value = await QRCode.toDataURL(data.otpauth_uri, { margin: 1, width: 192 })
    step.value = 'enroll'
  } catch (err) {
    error.value = errorMessage(err)
  } finally {
    loading.value = false
  }
}

async function confirmEnroll(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    await authApi.totpVerify(code.value.trim())
    await auth.reloadUser()
    reset()
    message.value = 'Autenticazione a due fattori attivata.'
  } catch (err) {
    error.value = errorMessage(err, 'Codice non valido')
  } finally {
    loading.value = false
  }
}

async function disable(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    await authApi.totpDisable(password.value, code.value.trim())
    await auth.reloadUser()
    reset()
    message.value = 'Autenticazione a due fattori disattivata.'
  } catch (err) {
    error.value = errorMessage(err)
  } finally {
    loading.value = false
  }
}

const inputCls = 'w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500'
</script>

<template>
  <div class="space-y-4 text-sm">
    <div class="flex items-center gap-2">
      <span v-if="auth.user?.totp_enabled" class="inline-flex items-center gap-1.5 rounded-md bg-green-50 px-2 py-1 text-xs font-medium text-green-800 ring-1 ring-inset ring-green-200">
        <ShieldCheck class="h-3.5 w-3.5" aria-hidden="true" /> Attiva
      </span>
      <span v-else class="inline-flex items-center gap-1.5 rounded-md bg-slate-100 px-2 py-1 text-xs font-medium text-slate-700 ring-1 ring-inset ring-slate-200">
        <ShieldOff class="h-3.5 w-3.5" aria-hidden="true" /> Non attiva
      </span>
    </div>
    <p v-if="message" class="rounded-md bg-green-50 px-3 py-2 text-green-800" role="status">{{ message }}</p>

    <template v-if="step === 'idle'">
      <p class="text-slate-600">
        Con la 2FA, oltre alla password serve un codice generato da un'app di autenticazione
        (Microsoft Authenticator, Google Authenticator, 1Password…). È fortemente consigliata per tutti gli account.
      </p>
      <button v-if="!auth.user?.totp_enabled" type="button" :disabled="loading"
        class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
        @click="startEnroll">
        <Loader2 v-if="loading" class="h-4 w-4 animate-spin" /> Attiva 2FA
      </button>
      <button v-else type="button" class="rounded-md px-4 py-2 font-medium text-red-700 ring-1 ring-red-200 hover:bg-red-50" @click="step = 'disable'">
        Disattiva 2FA
      </button>
    </template>

    <form v-else-if="step === 'enroll'" class="space-y-3" @submit.prevent="confirmEnroll">
      <p class="text-slate-600">1. Inquadra il QR code con l'app di autenticazione.</p>
      <img v-if="qr" :src="qr" alt="QR code per configurare l'app di autenticazione" class="h-48 w-48 rounded-md ring-1 ring-slate-200" />
      <p class="text-xs text-slate-500">
        Non puoi inquadrarlo? Inserisci manualmente la chiave:
        <code class="select-all break-all font-mono text-slate-800">{{ secret }}</code>
      </p>
      <label for="totp-code" class="block text-slate-600">2. Inserisci il codice a 6 cifre mostrato dall'app.</label>
      <input id="totp-code" v-model="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required
        :class="[inputCls, 'max-w-[160px] text-center font-mono tracking-widest']" />
      <div class="flex gap-2">
        <button type="submit" :disabled="loading || code.trim().length < 6"
          class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
          <Loader2 v-if="loading" class="h-4 w-4 animate-spin" /> Conferma
        </button>
        <button type="button" class="rounded-md px-4 py-2 text-slate-600 hover:bg-slate-100" @click="reset">Annulla</button>
      </div>
    </form>

    <form v-else class="max-w-sm space-y-3" @submit.prevent="disable">
      <p class="text-slate-600">Per disattivare la 2FA conferma con password e codice attuale.</p>
      <input v-model="password" type="password" autocomplete="current-password" placeholder="Password" required :class="inputCls" />
      <input v-model="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="Codice a 6 cifre" required
        :class="[inputCls, 'font-mono tracking-widest']" />
      <div class="flex gap-2">
        <button type="submit" :disabled="loading"
          class="inline-flex items-center gap-2 rounded-md bg-red-600 px-4 py-2 font-semibold text-white hover:bg-red-500 disabled:opacity-50">
          <Loader2 v-if="loading" class="h-4 w-4 animate-spin" /> Disattiva
        </button>
        <button type="button" class="rounded-md px-4 py-2 text-slate-600 hover:bg-slate-100" @click="reset">Annulla</button>
      </div>
    </form>

    <p v-if="error" class="rounded-md bg-red-50 px-3 py-2 text-red-800" role="alert">{{ error }}</p>
  </div>
</template>
