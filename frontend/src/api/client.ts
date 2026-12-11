import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import type { TokenPair } from './types'

const REFRESH_KEY = 'shieldnis2.refresh'

// Access token lives only in memory; the refresh token survives reloads (MVP trade-off,
// see ARCHITECTURE.md: to be moved to an httpOnly cookie).
let accessToken: string | null = null
let onSessionExpired: (() => void) | null = null
let onPasswordChangeRequired: (() => void) | null = null

export const tokens = {
  get access() {
    return accessToken
  },
  get refresh() {
    return localStorage.getItem(REFRESH_KEY)
  },
  set(pair: TokenPair) {
    accessToken = pair.access_token
    localStorage.setItem(REFRESH_KEY, pair.refresh_token)
  },
  clear() {
    accessToken = null
    localStorage.removeItem(REFRESH_KEY)
  },
  onExpired(cb: () => void) {
    onSessionExpired = cb
  },
  onPasswordChangeRequired(cb: () => void) {
    onPasswordChangeRequired = cb
  },
}

export const http = axios.create({ baseURL: '/api/v1', timeout: 30_000 })

http.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`
  return config
})

// Single-flight refresh: concurrent 401s wait for the same refresh call.
let refreshing: Promise<string | null> | null = null

export async function refreshAccessToken(): Promise<string | null> {
  const refresh = tokens.refresh
  if (!refresh) return null
  refreshing ??= axios
    .post<TokenPair>('/api/v1/auth/refresh', { refresh_token: refresh })
    .then(({ data }) => {
      tokens.set(data)
      return data.access_token
    })
    .catch(() => {
      tokens.clear()
      return null
    })
    .finally(() => {
      refreshing = null
    })
  return refreshing
}

type RetryConfig = InternalAxiosRequestConfig & { _retried?: boolean }

http.interceptors.response.use(undefined, async (error: AxiosError) => {
  const original = error.config as RetryConfig | undefined
  const isAuthCall = original?.url?.startsWith('/auth/')
  if (error.response?.status === 401 && original && !original._retried && !isAuthCall) {
    original._retried = true
    const token = await refreshAccessToken()
    if (token) {
      original.headers.Authorization = `Bearer ${token}`
      return http(original)
    }
    onSessionExpired?.()
  }
  const detail = (error.response?.data as { detail?: unknown } | undefined)?.detail
  if (error.response?.status === 403 && detail === 'password_change_required') {
    onPasswordChangeRequired?.()
  }
  return Promise.reject(error)
})

export function errorMessage(err: unknown, fallback = 'Si è verificato un errore'): string {
  if (axios.isAxiosError(err)) {
    const detail = (err.response?.data as { detail?: unknown } | undefined)?.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail[0]?.msg) {
      return String(detail[0].msg).replace(/^Value error, /, '')
    }
    if (!err.response) return 'Server non raggiungibile'
  }
  return fallback
}
