<script setup lang="ts">
import { Building2 } from 'lucide-vue-next'
import { computed } from 'vue'
import { useOrgStore } from '@/stores/org'

const org = useOrgStore()
const model = computed({
  get: () => org.selectedId ?? '',
  set: (id: string) => org.select(id || null),
})
</script>

<template>
  <label class="flex items-center gap-2">
    <Building2 class="h-4 w-4 text-slate-500" aria-hidden="true" />
    <span class="sr-only">Organizzazione</span>
    <select
      v-model="model"
      class="max-w-[260px] rounded-md bg-white py-1.5 pl-3 pr-8 text-sm font-medium ring-1 ring-slate-300 focus:ring-2 focus:ring-indigo-500"
      :disabled="org.organizations.length <= 1"
    >
      <option v-for="o in org.organizations" :key="o.id" :value="o.id">{{ o.name }}</option>
    </select>
  </label>
</template>
