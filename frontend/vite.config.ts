import path from 'path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

function parsePort(raw: string | undefined, fallback: number): number {
  const n = Number(raw)
  if (Number.isInteger(n) && n >= 1 && n <= 65535) return n
  return fallback
}

const apiPort = parsePort(process.env.AUTOPOC_API_PORT, 5092)
const uiPort = parsePort(process.env.AUTOPOC_UI_PORT, 5091)

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: uiPort,
    strictPort: true,
    proxy: {
      '/api': {
        target: `http://127.0.0.1:${apiPort}`,
        // 全量导出知识库可能耗时数分钟
        timeout: 600_000,
      },
      '/ws': {
        target: `ws://127.0.0.1:${apiPort}`,
        ws: true,
      },
    },
  },
})
