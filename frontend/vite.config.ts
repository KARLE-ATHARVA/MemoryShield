import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    proxy: {
      '/api':
        process.env.MEMORYSHIELD_TEST_PROXY === '1'
          ? 'http://127.0.0.1:8014'
          : 'http://127.0.0.1:8000',
    },
    port: 5173,
    strictPort: true,
  },
})
