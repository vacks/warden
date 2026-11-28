import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

import pkg from './package.json'

export default defineConfig({
  plugins: [vue()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_API_TARGET ?? 'http://warden:8443',
        changeOrigin: true,
        ws: true,
      },
      '/healthz': {
        target: process.env.VITE_API_TARGET ?? 'http://warden:8443',
        changeOrigin: true,
      },
    },
  },
})
