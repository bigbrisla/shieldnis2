import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { refreshAccessToken, tokens } from '@/api/client'
import { authApi } from '@/api/endpoints'
import type { Role, User } from '@/api/types'

export const ROLE_LABELS: Record<Role, string> = {
  msp_admin: 'Amministratore MSP',
  analyst: 'Analista',
  client_readonly: 'Cliente (sola lettura)',
}

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const ready = ref(false)

  const isAuthenticated = computed(() => user.value !== null)
  const canScan = computed(() => user.value?.role === 'msp_admin' || user.value?.role === 'analyst')
  const isAdmin = computed(() => user.value?.role === 'msp_admin')

  /** Restore the session from the stored refresh token (page reload). */
  async function bootstrap(): Promise<void> {
    if (ready.value) return
    try {
      if (tokens.refresh && (await refreshAccessToken())) {
        user.value = await authApi.me()
      }
    } catch {
      tokens.clear()
    } finally {
      ready.value = true
    }
  }

  async function login(email: string, password: string, otp?: string): Promise<void> {
    tokens.set(await authApi.login(email, password, otp))
    user.value = await authApi.me()
  }

  async function logout(): Promise<void> {
    const refresh = tokens.refresh
    tokens.clear()
    user.value = null
    if (refresh) await authApi.logout(refresh).catch(() => undefined)
  }

  /** Change own password; the backend revokes all sessions and returns a fresh pair. */
  async function changePassword(current: string, next: string): Promise<void> {
    tokens.set(await authApi.changePassword(current, next))
    user.value = await authApi.me()
  }

  async function reloadUser(): Promise<void> {
    user.value = await authApi.me()
  }

  function expire(): void {
    tokens.clear()
    user.value = null
  }

  return {
    user, ready, isAuthenticated, canScan, isAdmin,
    bootstrap, login, logout, changePassword, reloadUser, expire,
  }
})
