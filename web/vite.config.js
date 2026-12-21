import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// base './' permite servir la carpeta dist desde cualquier ruta o bucket estático.
export default defineConfig({
  base: './',
  plugins: [react()],
  build: { outDir: 'dist', sourcemap: false },
  server: { proxy: { '/api': 'http://localhost:8765', '/stream': 'http://localhost:8765' } },
})
