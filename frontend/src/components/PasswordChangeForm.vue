<script setup lang="ts">
import { Loader2 } from 'lucide-vue-next'
import { computed, ref } from 'vue'
import { errorMessage } from '@/api/client'
import { useAuthStore } from '@/stores/auth'

defineProps<{ submitLabel?: string; currentLabel?: string }>()
const emit = defineEmits<{ done: [] }>()

const MIN_LENGTH = 12 // mirrors backend core/security.py::PASSWORD_MIN_LENGTH

const auth = useAuthStore()
const current = ref('')
const next = ref('')
const confirm = ref('')
const loading = ref(false)
const error = ref<string | null>(null)

const tooShort = computed(() => next.value.length > 0 && next.value.length < MIN_LENGTH)
const mismatch = computed(() => confirm.value.length > 0 && confirm.value !== next.value)
const canSubmit = computed(
  () => current.value && next.value.length >= MIN_LENGTH && next.value === confirm.value && !loading.value,
)

async function submit(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    await auth.changePassword(current.value, next.value)
    current.value = next.value = confirm.value = ''
    emit('done')
  } catch (err) {
    error.value = errorMessage(err, 'Cambio password non riuscito')
  } finally {
    loading.value = false
  }
}

const inputCls = 'mt-1 w-full rounded-md px-3 py-2 text-sm ring-1 ring-slate-300 focus:outline-none focus:ring-2 focus:ring-indigo-500'
</script>

<template>
  <form class="space-y-4" @submit.prevent="submit">
    <div>
      <label for="pw-current" class="block text-sm font-medium text-slate-700">{{ currentLabel ?? 'Password attuale' }}</label>
      <input id="pw-current" v-model="current" type="password" autocomplete="current-password" required :class="inputCls" />
    </div>
    <div>
      <label for="pw-new" class="block text-sm font-medium text-slate-700">Nuova password</label>
      <input id="pw-new" v-model="next" type="password" autocomplete="new-password" required :class="inputCls" aria-describedby="pw-hint" />
      <p id="pw-hint" class="mt-1 text-xs" :class="tooShort ? 'text-red-700' : 'text-slate-500'">
        Almeno {{ MIN_LENGTH }} caratteri. Una frase di più parole è sicura e facile da ricordare.
      </p>
    </div>
    <div>
      <label for="pw-confirm" class="block text-sm font-medium text-slate-700">Conferma nuova password</label>
      <input id="pw-confirm" v-model="confirm" type="password" autocomplete="new-password" required :class="inputCls" />
      <p v-if="mismatch" class="mt-1 text-xs text-red-700">Le password non coincidono.</p>
    </div>
    <p v-if="error" class="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800" role="alert">{{ error }}</p>
    <button type="submit" :disabled="!canSubmit"
      class="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50">
      <Loader2 v-if="loading" class="h-4 w-4 animate-spin" />
      {{ submitLabel ?? 'Aggiorna password' }}
    </button>
  </form>
</template>
