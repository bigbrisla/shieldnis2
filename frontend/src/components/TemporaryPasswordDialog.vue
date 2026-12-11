<script setup lang="ts">
import { Check, Copy, KeyRound } from 'lucide-vue-next'
import { ref } from 'vue'
import BaseModal from '@/components/BaseModal.vue'

defineProps<{ email: string; password: string; title: string }>()
const emit = defineEmits<{ close: [] }>()
const copied = ref(false)

async function copy(text: string): Promise<void> {
  await navigator.clipboard.writeText(text)
  copied.value = true
  setTimeout(() => (copied.value = false), 1500)
}
</script>

<template>
  <BaseModal :title="title" @close="emit('close')">
    <div class="space-y-4 text-sm">
      <p class="text-slate-600">
        Comunica a <span class="font-medium text-slate-900">{{ email }}</span> questa password temporanea tramite un
        canale sicuro. Al primo accesso dovrà sceglierne una nuova.
      </p>
      <div class="flex items-center gap-2 rounded-md bg-slate-50 p-3 ring-1 ring-slate-200">
        <KeyRound class="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
        <code class="flex-1 select-all break-all font-mono text-base text-slate-900">{{ password }}</code>
        <button type="button" class="rounded p-1.5 text-slate-500 hover:bg-white hover:text-slate-900" aria-label="Copia password" @click="copy(password)">
          <Check v-if="copied" class="h-4 w-4 text-green-700" /><Copy v-else class="h-4 w-4" />
        </button>
      </div>
      <p class="rounded-md bg-amber-50 px-3 py-2 text-amber-800 ring-1 ring-inset ring-amber-200">
        Non sarà più visibile dopo la chiusura di questa finestra.
      </p>
      <div class="text-right">
        <button type="button" class="rounded-md bg-slate-900 px-4 py-2 font-semibold text-white hover:bg-slate-700" @click="emit('close')">
          Ho preso nota
        </button>
      </div>
    </div>
  </BaseModal>
</template>
