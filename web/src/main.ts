import { createApp } from 'vue'
import App from './App.vue'
import router from './app/router'
import { initializeTheme } from './lib/theme'
import { initializeLocale } from './lib/i18n'
import { installAuthHandling } from './app/auth'
import './styles/main.css'

initializeTheme()
initializeLocale()
installAuthHandling(router)
// Navigation stays hidden until the first guarded route resolves.
createApp(App).use(router).mount('#app')
