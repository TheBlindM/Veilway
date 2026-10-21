import { createApp } from 'vue'
import ComponentFixture from './ComponentFixture.vue'
import { initializeTheme } from '../../src/lib/theme'
import '../../src/styles/main.css'
initializeTheme()
createApp(ComponentFixture).mount('#app')
