import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

const backendUrl = process.env.VITE_BACKEND_URL || 'http://127.0.0.1:8088'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      // During development, proxy API + MCP calls to the Rust server.
      '/api': { target: backendUrl, ws: true },
      '/mcp': backendUrl,
      '/healthz': backendUrl,
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
})
