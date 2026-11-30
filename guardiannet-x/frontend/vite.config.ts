import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  // Inside Docker Compose the backend service is reachable at http://backend:8000.
  // For local dev (npm run dev outside Docker), override via VITE_API_BASE_URL.
  const apiTarget = env.VITE_API_BASE_URL || 'http://backend:8000'

  return {
    plugins: [react()],
    server: {
      host: '0.0.0.0',
      port: 5173,
      proxy: {
        '/api':    { target: apiTarget, changeOrigin: true, ws: true },
        '/health': { target: apiTarget, changeOrigin: true },
      },
    },
    preview: {
      host: '0.0.0.0',
      port: 5173,
    },
  }
})
