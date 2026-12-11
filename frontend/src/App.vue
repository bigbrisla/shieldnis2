<script setup lang="ts">
import { Building2, LayoutDashboard, LogOut, Menu, ShieldCheck, UserCog, Users, X } from 'lucide-vue-next'
import { computed, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'
import OrgSelector from '@/components/OrgSelector.vue'
import { ROLE_LABELS, useAuthStore } from '@/stores/auth'
import { useOrgStore } from '@/stores/org'
import { useScanStore } from '@/stores/scans'

const auth = useAuthStore()
const org = useOrgStore()
const scans = useScanStore()
const route = useRoute()
const router = useRouter()
const mobileOpen = ref(false)

const isPublic = computed(() => route.meta.public === true || route.meta.bare === true)
const nav = computed(() => [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, show: true },
  { to: '/organizations', label: 'Organizzazioni e domini', icon: Building2, show: auth.canScan },
  { to: '/users', label: 'Utenti', icon: Users, show: auth.isAdmin },
  { to: '/account', label: 'Il mio account', icon: UserCog, show: true },
].filter((n) => n.show))

watch(
  () => auth.isAuthenticated && !auth.user?.must_change_password,
  (ok) => {
    if (ok && !auth.user?.must_change_password) void org.loadOrganizations()
    else { org.reset(); scans.stop() }
  },
  { immediate: true },
)
watch(() => route.fullPath, () => { mobileOpen.value = false })

async function logout(): Promise<void> {
  await auth.logout()
  await router.push({ name: 'login' })
}
</script>

<template>
  <RouterView v-if="isPublic || !auth.isAuthenticated" />
  <div v-else class="min-h-screen lg:flex">
    <!-- Sidebar -->
    <aside
      class="fixed inset-y-0 left-0 z-40 w-64 transform bg-slate-900 text-slate-200 transition-transform lg:static lg:translate-x-0"
      :class="mobileOpen ? 'translate-x-0' : '-translate-x-full'"
    >
      <div class="flex h-16 items-center gap-2 px-5">
        <ShieldCheck class="h-7 w-7 text-indigo-400" aria-hidden="true" />
        <span class="text-lg font-semibold text-white">ShieldNIS2</span>
        <button class="ml-auto lg:hidden" aria-label="Chiudi menu" @click="mobileOpen = false"><X class="h-5 w-5" /></button>
      </div>
      <nav class="mt-4 space-y-1 px-3">
        <RouterLink
          v-for="item in nav"
          :key="item.to"
          :to="item.to"
          class="flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium hover:bg-slate-800"
          exact-active-class="bg-slate-800 text-white"
        >
          <component :is="item.icon" class="h-4 w-4" aria-hidden="true" /> {{ item.label }}
        </RouterLink>
      </nav>
      <div class="absolute inset-x-0 bottom-0 border-t border-slate-800 p-4">
        <p class="truncate text-sm font-medium text-white">{{ auth.user?.full_name }}</p>
        <p class="truncate text-xs text-slate-400">{{ auth.user?.email }}</p>
        <p v-if="auth.user" class="mt-1 text-xs text-indigo-300">{{ ROLE_LABELS[auth.user.role] }}</p>
        <button class="mt-3 inline-flex items-center gap-2 text-sm text-slate-300 hover:text-white" @click="logout">
          <LogOut class="h-4 w-4" aria-hidden="true" /> Esci
        </button>
      </div>
    </aside>
    <div v-if="mobileOpen" class="fixed inset-0 z-30 bg-slate-900/40 lg:hidden" @click="mobileOpen = false" />

    <!-- Main -->
    <div class="min-w-0 flex-1">
      <header class="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-slate-200 bg-white/90 px-4 backdrop-blur sm:px-6">
        <button class="lg:hidden" aria-label="Apri menu" @click="mobileOpen = true"><Menu class="h-5 w-5" /></button>
        <OrgSelector v-if="org.organizations.length" />
      </header>
      <main class="mx-auto max-w-7xl p-4 sm:p-6">
        <RouterView />
      </main>
    </div>
  </div>
</template>
