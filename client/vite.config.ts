import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// https://vite.dev/config/
export default defineConfig({
  build: {
    outDir: 'build',
    sourcemap: true
  },
  plugins: [react()],
  server: {
    open: true,
    port: 3000
  },
  test: {
    environment: 'jsdom',
    // Node 25+ has its own localStorage, which hides jsdom's and, with no
    // --localstorage-file, is undefined. Turned off, so the tests get jsdom's
    // on every Node version (CI runs the current LTS).
    execArgv: ['--no-experimental-webstorage'],
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
  }
})