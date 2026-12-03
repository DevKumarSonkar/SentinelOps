import { defineConfig } from '@playwright/test'

const apiUrl = 'http://127.0.0.1:18000'
const python = process.env.PYTHON_EXECUTABLE ?? (process.platform === 'win32' ? '..\\.venv\\Scripts\\python.exe' : 'python3')

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:14173',
    browserName: 'chromium',
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'desktop', use: { viewport: { width: 1440, height: 900 } } },
    { name: 'mobile', use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
  ],
  webServer: [
    {
      command: `"${python}" scripts/e2e_api.py`,
      url: `${apiUrl}/health`,
      reuseExistingServer: false,
      timeout: 30_000,
      env: {
        E2E_API_HOST: '127.0.0.1',
        E2E_API_PORT: '18000',
        E2E_CORS_ORIGINS: 'http://127.0.0.1:14173',
      },
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --port 14173 --strictPort --bypass-lock',
      url: 'http://127.0.0.1:14173',
      reuseExistingServer: false,
      timeout: 30_000,
      env: { VITE_API_URL: apiUrl },
    },
  ],
})
