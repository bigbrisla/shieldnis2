import { createPinia } from 'pinia'
import { createApp } from 'vue'
import { tokens } from '@/api/client'
import App from '@/App.vue'
import router from '@/router'
import { useAuthStore } from '@/stores/auth'
import './style.css'

const app = createApp(App)
app.use(createPinia())
app.use(router)

tokens.onExpired(() => {
  useAuthStore().expire()
  void router.push({ name: 'login', query: { expired: '1' } })
})

tokens.onPasswordChangeRequired(() => {
  void router.push({ name: 'change-password' })
})

app.mount('#app')
