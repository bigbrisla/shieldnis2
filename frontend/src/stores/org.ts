import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { orgApi } from '@/api/endpoints'
import type { Dashboard, Domain, Organization } from '@/api/types'

const SELECTED_KEY = 'shieldnis2.org'

export const useOrgStore = defineStore('org', () => {
  const organizations = ref<Organization[]>([])
  const selectedId = ref<string | null>(localStorage.getItem(SELECTED_KEY))
  const dashboard = ref<Dashboard | null>(null)
  const domains = ref<Domain[]>([])
  const loading = ref(false)

  const selected = computed(
    () => organizations.value.find((o) => o.id === selectedId.value) ?? null,
  )

  async function loadOrganizations(): Promise<void> {
    organizations.value = await orgApi.list()
    if (!organizations.value.some((o) => o.id === selectedId.value)) {
      select(organizations.value[0]?.id ?? null)
    }
  }

  function select(id: string | null): void {
    selectedId.value = id
    dashboard.value = null
    domains.value = []
    if (id) localStorage.setItem(SELECTED_KEY, id)
    else localStorage.removeItem(SELECTED_KEY)
  }

  async function loadDashboard(): Promise<void> {
    const id = selectedId.value
    if (!id) return
    loading.value = true
    try {
      const [dash, doms] = await Promise.all([orgApi.dashboard(id), orgApi.domains(id)])
      if (id === selectedId.value) {
        dashboard.value = dash
        domains.value = doms
      }
    } finally {
      loading.value = false
    }
  }

  async function loadDomains(): Promise<void> {
    if (selectedId.value) domains.value = await orgApi.domains(selectedId.value)
  }

  function reset(): void {
    organizations.value = []
    dashboard.value = null
    domains.value = []
  }

  return {
    organizations, selectedId, selected, dashboard, domains, loading,
    loadOrganizations, select, loadDashboard, loadDomains, reset,
  }
})
